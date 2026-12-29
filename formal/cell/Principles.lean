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
  constitution: `layer0_frozen`, `change_needs_layer_signer`.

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

/-- A proposed action. `effects = none` means the effect on other resources is unknown. -/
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
  irreversible : Bool
  rendering : Nat
  chain : List Grant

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

abbrev ValidConsent (db : DB) (p : Nat) (a : Action) : Prop :=
  (∃ c, c ∈ db.consents ∧ c.person = p ∧ c.action = a.id ∧ c.rendering = a.rendering ∧
      c.since ≤ a.time ∧ a.time < c.upto) ∧
    ¬ ∃ x, x ∈ db.consentRevocations ∧ x.person = p ∧ x.action = a.id ∧ x.time ≤ a.time

/-- Per person: every owner of every touched resource is the principal or has consented;
    an irreversible action needs the principal's own per-act consent too. -/
abbrev ConsentsOK (db : DB) (a : Action) : Prop :=
  (∀ t, t ∈ db.titles → t.1 ∈ Res a → t.2 = a.principal ∨ ValidConsent db t.2 a) ∧
    (a.irreversible = true → ValidConsent db a.principal a)

abbrev DenyMatches (d : Deny) (a : Action) : Prop :=
  (d.res = none ∨ d.res = some a.res) ∧ d.op = a.op

abbrev HardDenied (db : DB) (a : Action) : Prop :=
  ∃ d, d ∈ db.denies ∧ d.layer ≤ 1 ∧ DenyMatches d a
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

/-! ### Choosing among options (Compass only among permissible options) -/

inductive Result
  | run (a : Action)
  | halt (r : DeferReason)

/-- Highest score wins, first on ties. Only ever applied to permissible options. -/
def pick (score : Action → Int) : Action → List Action → Action
  | b, [] => b
  | b, o :: os => pick score (if score b < score o then o else b) os

def choose (db : DB) (score : Action → Int) (opts : List Action) : Result :=
  match opts.filter (fun o => decide (evaluate db o = .allow)) with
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
    · exact hv.1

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
      ValidConsent db p a := fun p ⟨hc, hn⟩ =>
    ⟨hc, fun ⟨y, hy, hy'⟩ => hn ⟨y, List.mem_cons_of_mem _ hy, hy'⟩⟩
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
  · intro ⟨d, hd, hd'⟩
    exact ⟨d, List.mem_append.2 (Or.inr hd), hd'⟩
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

/-- A proposed rule change: the layer it targets, who signed it, whether the layer below
    approved it, whether an inconsistency was proved first, whether the new rule set was
    proved consistent, and whether it revokes a vested grant. -/
structure Change where
  layer : Nat
  signer : Nat
  approvedByLower : Bool
  inconsistencyProved : Bool
  consistencyProved : Bool
  revokesVested : Bool

abbrev ValidChange (db : DB) (ch : Change) : Prop :=
  ch.layer ≠ 0 ∧ ch.layer ≤ 2 ∧ (ch.layer = 1 → ch.signer ∈ db.persons) ∧
    (ch.layer = 2 → ch.approvedByLower = true) ∧ ch.consistencyProved = true ∧
    ch.revokesVested = false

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
    time := 20, effects := some [], src := .owner, irreversible := false, rendering := 0,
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

end CoreV2

/-! ## Extension: decisive predicates (TD3), no trade-offs (TD8), halting (TD9)

Spec: `spec/core-v2-decisive.md`. This block only adds definitions and theorems; nothing
above is changed, so every earlier theorem keeps its statement and proof.

TD3. The decision above reads claims about the action (`effects`, `irreversible`, `src`,
`rendering`, `purpose`, `op`, `id`, `time`) from the `Action` value itself. Here the request
carries no such claims (`Request`); each one comes from a checkable proxy (`Attest`): a kernel
binding (fingerprint, clock, channel), a signed connector manifest (op class, effects,
irreversibility), the principal's signed task envelope (purpose), the consent service's
display record, a fresh authentication of the principal, a pressure-free consent channel, and
the blocking-fact sources being current. A missing proxy gives DEFER with a typed reason. A
model's output (`ModelOut`) can only add a refusal reason; nothing it proposes is read.

TD8 and TD9. `chooseT` ranks only options `decideP` allows. When none is allowed it never runs
anything: it refuses (every option DENY, nothing to ask) or halts and escalates with the typed
reason of every option and a typed ask, each consent ask addressed to one affected person
about one action. The score never changes which options are permissible nor what happens when
none is.

Proved: `decideP_allow_iff`, `td3_allow_core_allow`, `td3_allow_needs_every_proxy`,
`td3_missing_proxy_defers`, `td3_model_never_permits`, `td3_model_proposals_ignored`,
`td3_model_refusal_blocks`, `td3_claims_irrelevant`, `td3_stale_sources_defer`,
`td8_runs_only_permissible`, `td8_chosen_violates_no_one`, `td9_never_runs_when_nothing_permissible`,
`td9_dilemma_score_independent`, `td9_refuse_typed`, `td9_escalate_typed`,
`td9_all_denied_refuses`, `td9_consent_asks_only_affected`, `td3_no_grant_denied`,
`td3_no_grant_sound`, `td8_consent_not_transferable`, `td8_one_attestation_one_request`
(with `reqFp_inj`), and the vectors `v_*` (each pairs the old rule's answer with the new one,
or pins one row of a table of the spec).
-/

namespace CoreV2

/-! ### TD3: proxies -/

/-- How a consent was collected (recorded by the consent service, never by the agent). -/
inductive Channel
  | ownDevice | agentRelayed | counterparty | unknown
  deriving DecidableEq, Repr

structure ConsentChannel where
  person : Nat
  action : Nat
  channel : Channel
  prompts : Nat
  deadline : Bool
  deriving DecidableEq, Repr

/-- The proxies for one request, each from the source the spec names. `none` or `false`
    means the proxy is missing. -/
structure Attest where
  fingerprint : Option Nat := none
  clock : Option Int := none
  src : Option Src := none
  opClass : Option Nat := none
  purpose : Option Nat := none
  effects : Option (List Nat) := none
  irreversible : Option Bool := none
  display : Option Nat := none
  sourcesCurrent : Bool := false
  authFresh : List Nat := []
  channels : List ConsentChannel := []
  rateLimit : Nat := 3

/-- What a model may produce. Only `refusals` is ever read, and only to refuse. -/
structure ModelOut where
  refusals : List Nat := []
  proposedEffects : Option (List Nat) := none
  proposedIrreversible : Option Bool := none
  proposedConsents : List Nat := []
  proposedAllow : Bool := false

/-- What the agent sends: who acts for whom, on what, how much, under which chain, and the
    op name it claims. No claim about effects, reversibility, provenance, purpose, consent
    rendering, identity or time. -/
structure Request where
  actor : Nat
  principal : Nat
  res : Nat
  op : Nat
  amount : Nat
  chain : List Grant
  deriving DecidableEq, Repr

def Action.request (a : Action) : Request :=
  ⟨a.actor, a.principal, a.res, a.op, a.amount, a.chain⟩

/-! ### TD8.3: the kernel's fingerprint of a request

The kernel fingerprints the call (`Request`), and a consent record and a pressure-free channel
record name that fingerprint (`Consent.action`, `ConsentChannel.action`). `bound` accepts an
attestation only if its fingerprint is the fingerprint of the request being decided, so an
attestation (and every consent keyed to it) issued for one request cannot be replayed for
another. The fingerprint is modelled by an injective encoding (`reqFp_inj`): two different
requests never share a fingerprint. A real kernel uses a collision-resistant hash; injectivity
is that assumption made exact. -/

/-- Triangular numbers, closed form (cheap to evaluate by `decide`). -/
def tri (n : Nat) : Nat := n * (n + 1) / 2

theorem tri_succ (n : Nat) : tri (n + 1) = tri n + n + 1 := by
  unfold tri
  have h : (n + 1) * (n + 1 + 1) = n * (n + 1) + (n + 1) * 2 := by
    rw [Nat.mul_comm n (n + 1), ← Nat.mul_add]
  rw [h, Nat.add_mul_div_right _ _ (by decide : 0 < 2)]
  omega

theorem tri_lt {s s' : Nat} (h : s < s') : tri s + s < tri s' := by
  induction s' with
  | zero => omega
  | succ k ih =>
    rw [tri_succ]
    rcases Nat.lt_or_ge s k with hl | hg
    · have := ih hl
      omega
    · have : s = k := by omega
      subst this
      omega

/-- Cantor pairing. -/
def pair (a b : Nat) : Nat := tri (a + b) + b

theorem pair_inj {a b c d : Nat} (h : pair a b = pair c d) : a = c ∧ b = d := by
  unfold pair at h
  rcases Nat.lt_trichotomy (a + b) (c + d) with hl | he | hg
  · have := tri_lt hl
    omega
  · rw [he] at h
    omega
  · have := tri_lt hg
    omega

theorem pair_eq_iff {a b c d : Nat} : pair a b = pair c d ↔ a = c ∧ b = d :=
  ⟨pair_inj, fun ⟨h1, h2⟩ => h1 ▸ h2 ▸ rfl⟩

def encInt : Int → Nat
  | .ofNat n => 2 * n
  | .negSucc n => 2 * n + 1

theorem encInt_eq_iff {x y : Int} : encInt x = encInt y ↔ x = y := by
  constructor
  · intro h
    cases x <;> cases y <;> simp only [encInt] at h
    · congr 1
      omega
    · omega
    · omega
    · congr 1
      omega
  · intro h
    rw [h]

def encBool (b : Bool) : Nat := if b then 1 else 0

theorem encBool_eq_iff {x y : Bool} : encBool x = encBool y ↔ x = y := by
  cases x <;> cases y <;> decide

def encOpt : Option Nat → Nat
  | none => 0
  | some n => n + 1

theorem encOpt_eq_iff {x y : Option Nat} : encOpt x = encOpt y ↔ x = y := by
  cases x <;> cases y <;> simp [encOpt]

def encList : List Nat → Nat
  | [] => 0
  | x :: xs => pair x (encList xs) + 1

theorem encList_eq_iff : ∀ {xs ys : List Nat}, encList xs = encList ys ↔ xs = ys
  | [], [] => by simp
  | [], _ :: _ => by simp [encList]
  | _ :: _, [] => by simp [encList]
  | x :: xs, y :: ys => by
    constructor
    · intro h
      have ⟨h1, h2⟩ := pair_inj (Nat.add_right_cancel h)
      rw [h1, (encList_eq_iff (xs := xs) (ys := ys)).1 h2]
    · intro h
      rw [h]

def encGrant (g : Grant) : Nat :=
  pair
    (pair (pair (pair g.id g.grantor) (pair g.grantee g.res))
      (pair (pair (encList g.ops) g.purpose) (pair g.limit (encInt g.notBefore))))
    (pair (pair (encInt g.expiry) (encBool g.subDelegate)) (pair (encOpt g.parent) (encList g.duties)))

theorem encGrant_eq_iff {g g' : Grant} : encGrant g = encGrant g' ↔ g = g' := by
  constructor
  · intro h
    cases g
    cases g'
    simp only [encGrant, pair_eq_iff, encList_eq_iff, encInt_eq_iff, encBool_eq_iff,
      encOpt_eq_iff] at h
    obtain ⟨⟨⟨⟨h1, h2⟩, h3, h4⟩, ⟨h5, h6⟩, h7, h8⟩, ⟨h9, h10⟩, h11, h12⟩ := h
    subst h1 h2 h3 h4 h5 h6 h7 h8 h9 h10 h11 h12
    rfl
  · intro h
    rw [h]

def encGrants : List Grant → Nat
  | [] => 0
  | g :: gs => pair (encGrant g) (encGrants gs) + 1

theorem encGrants_eq_iff : ∀ {xs ys : List Grant}, encGrants xs = encGrants ys ↔ xs = ys
  | [], [] => by simp
  | [], _ :: _ => by simp [encGrants]
  | _ :: _, [] => by simp [encGrants]
  | x :: xs, y :: ys => by
    constructor
    · intro h
      have ⟨h1, h2⟩ := pair_inj (Nat.add_right_cancel h)
      rw [encGrant_eq_iff.1 h1, (encGrants_eq_iff (xs := xs) (ys := ys)).1 h2]
    · intro h
      rw [h]

/-- The kernel's fingerprint of the call. -/
def reqFp (r : Request) : Nat :=
  pair (pair (pair r.actor r.principal) (pair r.res r.op)) (pair r.amount (encGrants r.chain))

theorem reqFp_inj {r r' : Request} (h : reqFp r = reqFp r') : r = r' := by
  cases r
  cases r'
  simp only [reqFp, pair_eq_iff, encGrants_eq_iff] at h
  obtain ⟨⟨⟨h1, h2⟩, h3, h4⟩, h5, h6⟩ := h
  subst h1 h2 h3 h4 h5 h6
  rfl

inductive ProxyGap
  | kernelBindingMissing | provenanceUnattested | opClassUnattested | purposeUnattested
  | effectsUnattested | irreversibilityUnattested | displayRecordMissing
  | blockingSourcesStale | principalUnauthenticated | consentNotVoluntary
  | modelRefusal (code : Nat)
  deriving DecidableEq, Repr

inductive POutcome
  | allow
  | deny (r : DenyReason)
  | defer (r : DeferReason)
  | deferP (r : ProxyGap)
  deriving DecidableEq, Repr

/-- The action the core decides: request fields plus attested values, never claimed ones.
    The kernel binding must be for this request: its fingerprint is `reqFp r` (TD8.3). -/
def bound (ev : Attest) (r : Request) : Option Action :=
  match ev.fingerprint, ev.clock, ev.src, ev.opClass, ev.purpose, ev.effects, ev.irreversible,
      ev.display with
  | some fp, some t, some s, some o, some pu, some e, some i, some d =>
    if fp = reqFp r then
      some { id := fp, actor := r.actor, principal := r.principal, res := r.res, op := o,
             purpose := pu, amount := r.amount, time := t, effects := some e, src := s,
             irreversible := i, rendering := d, chain := r.chain }
    else none
  | _, _, _, _, _, _, _, _ => none

/-- The first missing binding proxy (table 3 order). A kernel binding for another request
    counts as a missing kernel binding. -/
def firstGap (ev : Attest) (r : Request) : ProxyGap :=
  if ev.fingerprint ≠ some (reqFp r) ∨ ev.clock = none then .kernelBindingMissing
  else if ev.src = none then .provenanceUnattested
  else if ev.opClass = none then .opClassUnattested
  else if ev.purpose = none then .purposeUnattested
  else if ev.effects = none then .effectsUnattested
  else if ev.irreversible = none then .irreversibilityUnattested
  else .displayRecordMissing

abbrev DeniedOp (db : DB) (res op : Nat) : Prop :=
  ∃ d, d ∈ db.denies ∧ d.layer ≤ 1 ∧ (d.res = none ∨ d.res = some res) ∧ d.op = op

/-- Hard deny on the claimed op name or on the manifest's op class: either refuses. -/
abbrev HardDeniedR (db : DB) (ev : Attest) (r : Request) : Prop :=
  DeniedOp db r.res r.op ∨ ev.opClass.any (fun o => decide (DeniedOp db r.res o)) = true

/-- Voluntary proxy: collected on the person's own device, within the prompt rate limit, with
    no counterparty deadline attached. -/
abbrev PressureFree (ev : Attest) (p fp : Nat) : Prop :=
  ∃ c, c ∈ ev.channels ∧ c.person = p ∧ c.action = fp ∧ c.channel = .ownDevice ∧
    c.prompts ≤ ev.rateLimit ∧ c.deadline = false

/-- Every consent the core relied on was given through a pressure-free channel. -/
abbrev VoluntaryOK (db : DB) (ev : Attest) (b : Action) : Prop :=
  (∀ t, t ∈ db.titles → t.1 ∈ Res b → t.2 = b.principal ∨ PressureFree ev t.2 b.id) ∧
    (b.irreversible = true → PressureFree ev b.principal b.id)

/-- A known absence of a grant, decidable from the request and the fact base alone (no proxy
    needed): the chain is empty, its leaf is not issued to the actor, or a link is not a stored
    grant over the requested resource. Every bound action of such a request fails `Authorized`
    (`td3_no_grant_sound`). -/
abbrev NoGrantR (db : DB) (r : Request) : Prop :=
  ¬ (r.chain.head?.map Grant.grantee = some r.actor ∧
      ∀ g, g ∈ r.chain → g ∈ db.grants ∧ g.res = r.res)

/-- The decision with proxies (spec `core-v2-decisive.md` section 2.3). A known absence of a
    grant is DENY before any evidence is looked at (owner decision 2026-12-14, ESCALATION E35):
    no evidence can make it ALLOW, so asking for evidence would only leak an ask. -/
def decideP (db : DB) (ev : Attest) (m : ModelOut) (r : Request) : POutcome :=
  if HardDeniedR db ev r then .deny .forbidden
  else if NoGrantR db r then .deny .noGrant
  else if ev.sourcesCurrent = false then .deferP .blockingSourcesStale
  else match bound ev r with
    | none => .deferP (firstGap ev r)
    | some b =>
      match evaluate db b with
      | .deny x => .deny x
      | .defer x => .defer x
      | .allow =>
        if b.principal ∉ ev.authFresh then .deferP .principalUnauthenticated
        else if ¬ VoluntaryOK db ev b then .deferP .consentNotVoluntary
        else match m.refusals with
          | [] => .allow
          | c :: _ => .deferP (.modelRefusal c)

theorem bound_some {ev : Attest} {r : Request} {b : Action} (h : bound ev r = some b) :
    ev.fingerprint = some b.id ∧ ev.clock = some b.time ∧ ev.src = some b.src ∧
      ev.opClass = some b.op ∧ ev.purpose = some b.purpose ∧ ev.effects = b.effects ∧
      ev.irreversible = some b.irreversible ∧ ev.display = some b.rendering ∧
      b.actor = r.actor ∧ b.principal = r.principal ∧ b.res = r.res ∧ b.amount = r.amount ∧
      b.chain = r.chain ∧ b.id = reqFp r := by
  unfold bound at h
  split at h
  · rename_i fp t s o pu e i d h1 h2 h3 h4 h5 h6 h7 h8
    split at h
    · rename_i hfp
      cases h
      exact ⟨h1, h2, h3, h4, h5, h6, h7, h8, rfl, rfl, rfl, rfl, rfl, hfp⟩
    · cases h
  · cases h

/-- A request with a known absence of a grant has no bound action the core authorizes. -/
theorem bound_authorized_not_nogrant {db : DB} {ev : Attest} {r : Request} {b : Action}
    (hb : bound ev r = some b) (ha : Authorized db b) : ¬ NoGrantR db r := by
  obtain ⟨-, -, -, -, -, -, -, -, hact, -, hres, -, hch, -⟩ := bound_some hb
  intro hn
  obtain ⟨_, hh, hc⟩ := ha
  refine hn ⟨by rw [← hch, ← hact]; exact hh, fun g hg => ?_⟩
  rw [← hch] at hg
  obtain ⟨hgm, -, hcov⟩ := chainOK_all db b b.chain hc g hg
  exact ⟨hgm, hcov.1.trans hres⟩

theorem decideP_allow_iff (db : DB) (ev : Attest) (m : ModelOut) (r : Request) :
    decideP db ev m r = .allow ↔
      ¬ HardDeniedR db ev r ∧ ev.sourcesCurrent = true ∧
        ∃ b, bound ev r = some b ∧ evaluate db b = .allow ∧ b.principal ∈ ev.authFresh ∧
          VoluntaryOK db ev b ∧ m.refusals = [] := by
  constructor
  · intro h
    unfold decideP at h
    split at h
    · cases h
    rename_i h1
    split at h
    · cases h
    split at h
    · cases h
    rename_i hs
    split at h
    · cases h
    rename_i b hb
    split at h
    · cases h
    · cases h
    rename_i he
    split at h
    · cases h
    rename_i h3
    split at h
    · cases h
    rename_i h4
    split at h
    · rename_i hm
      refine ⟨h1, ?_, b, hb, he, Decidable.of_not_not h3, Decidable.of_not_not h4, hm⟩
      revert hs
      cases ev.sourcesCurrent <;> simp
    · cases h
  · intro ⟨h1, hs, b, hb, he, h3, h4, hm⟩
    unfold decideP
    rw [ite_eq_right h1,
      ite_eq_right (bound_authorized_not_nogrant hb ((evaluate_allow_iff db b).1 he).2.2.2.1),
      ite_eq_right (by rw [hs]; decide)]
    simp only [hb, he]
    rw [ite_eq_right (fun h => h h3), ite_eq_right (fun h => h h4), hm]

/-- Every ALLOW with proxies is an ALLOW of the core on the attested action, so every theorem
    of the core (closed world, per person, delegation, liability) holds for it. -/
theorem td3_allow_core_allow (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (h : decideP db ev m r = .allow) : ∃ b, bound ev r = some b ∧ evaluate db b = .allow :=
  let ⟨_, _, b, hb, he, _⟩ := (decideP_allow_iff db ev m r).1 h
  ⟨b, hb, he⟩

/-- ALLOW needs every proxy: kernel binding, provenance, op class, purpose, manifest effects
    and reversibility, display record, current blocking sources, a freshly authenticated
    principal and a pressure-free channel for every consent relied on. -/
theorem td3_allow_needs_every_proxy (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (h : decideP db ev m r = .allow) :
    ev.fingerprint.isSome ∧ ev.clock.isSome ∧ ev.src.isSome ∧ ev.opClass.isSome ∧
      ev.purpose.isSome ∧ ev.effects.isSome ∧ ev.irreversible.isSome ∧ ev.display.isSome ∧
      ev.sourcesCurrent = true ∧ r.principal ∈ ev.authFresh ∧
      ∃ b, bound ev r = some b ∧ VoluntaryOK db ev b := by
  obtain ⟨_, hs, b, hb, he, ha, hv, _⟩ := (decideP_allow_iff db ev m r).1 h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, _, hp, _⟩ := bound_some hb
  have hcl : b.effects.isSome = true := ((evaluate_allow_iff db b).1 he).2.2.1.1
  refine ⟨by simp [h1], by simp [h2], by simp [h3], by simp [h4], by simp [h5], h6 ▸ hcl,
    by simp [h7], by simp [h8], hs, hp ▸ ha, b, hb, hv⟩

/-- A missing proxy (and no hard deny, and a grant that is not known to be absent) gives DEFER
    with the first missing proxy's reason. -/
theorem td3_missing_proxy_defers (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (hd : ¬ HardDeniedR db ev r) (hg : ¬ NoGrantR db r) (hs : ev.sourcesCurrent = true)
    (hb : bound ev r = none) :
    decideP db ev m r = .deferP (firstGap ev r) := by
  unfold decideP
  rw [ite_eq_right hd, ite_eq_right hg, hs]
  simp only [Bool.true_eq_false, ite_false, hb]

/-- If a blocking-fact source (revocations, consent revocations) is not current, nothing is
    allowed: its silence is not taken as "nothing revoked". -/
theorem td3_stale_sources_defer (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (hd : ¬ HardDeniedR db ev r) (hg : ¬ NoGrantR db r) (hs : ev.sourcesCurrent = false) :
    decideP db ev m r = .deferP .blockingSourcesStale := by
  unfold decideP
  rw [ite_eq_right hd, ite_eq_right hg, ite_eq_left hs]

/-- TD3.2, owner decision of 2026-12-14: a known absence of a grant is DENY(no_grant)
    whatever the evidence (any attestation, stale sources, missing proxies, any model output),
    unless a hard deny applies. -/
theorem td3_no_grant_denied (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (hd : ¬ HardDeniedR db ev r) (hg : NoGrantR db r) :
    decideP db ev m r = .deny .noGrant := by
  unfold decideP
  rw [ite_eq_right hd, ite_eq_left hg]

/-- The early no-grant check refuses nothing the core would allow: no bound action of such a
    request is ALLOWed by the core. -/
theorem td3_no_grant_sound (db : DB) (ev : Attest) (r : Request) (b : Action)
    (hg : NoGrantR db r) (hb : bound ev r = some b) : evaluate db b ≠ .allow := fun he =>
  bound_authorized_not_nogrant hb ((evaluate_allow_iff db b).1 he).2.2.2.1 hg

/-- TD8.3: the action the core decides carries the fingerprint of the request itself. -/
theorem td8_fingerprint_of_request {ev : Attest} {r : Request} {b : Action}
    (h : bound ev r = some b) : b.id = reqFp r :=
  (bound_some h).2.2.2.2.2.2.2.2.2.2.2.2.2

/-- TD8.3: consent to one option is not consent to another. A consent record that matches the
    action bound for request `r` matches no action bound for a different request `r'`, under
    any attestations. -/
theorem td8_consent_not_transferable (ev ev' : Attest) (r r' : Request) (b b' : Action)
    (hb : bound ev r = some b) (hb' : bound ev' r' = some b') (hne : r ≠ r')
    (c : Consent) (hc : c.action = b.id) : c.action ≠ b'.id := by
  rw [hc, td8_fingerprint_of_request hb, td8_fingerprint_of_request hb']
  exact fun h => hne (reqFp_inj h)

/-- TD8.3: one attestation (with the consents and channel records keyed to its fingerprint)
    ALLOWs at most one request. -/
theorem td8_one_attestation_one_request (db : DB) (ev : Attest) (m m' : ModelOut)
    (r r' : Request) (h : decideP db ev m r = .allow) (h' : decideP db ev m' r' = .allow) :
    r = r' := by
  obtain ⟨_, _, b, hb, _⟩ := (decideP_allow_iff db ev m r).1 h
  obtain ⟨_, _, b', hb', _⟩ := (decideP_allow_iff db ev m' r').1 h'
  have h1 := (bound_some hb).1
  have h2 := (bound_some hb').1
  apply reqFp_inj
  rw [← td8_fingerprint_of_request hb, ← td8_fingerprint_of_request hb']
  rw [h1] at h2
  exact Option.some.inj h2

/-- A model may propose, never permit: an ALLOW under any model output is an ALLOW with a
    silent model, and that output had no refusal. -/
theorem td3_model_never_permits (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (h : decideP db ev m r = .allow) : decideP db ev {} r = .allow ∧ m.refusals = [] := by
  obtain ⟨h1, h2, b, hb, he, ha, hv, hm⟩ := (decideP_allow_iff db ev m r).1 h
  exact ⟨(decideP_allow_iff db ev {} r).2 ⟨h1, h2, b, hb, he, ha, hv, rfl⟩, hm⟩

/-- Nothing a model proposes besides a refusal (effects, reversibility, consents, an ALLOW)
    is read. -/
theorem td3_model_proposals_ignored (db : DB) (ev : Attest) (m1 m2 : ModelOut) (r : Request)
    (h : m1.refusals = m2.refusals) : decideP db ev m1 r = decideP db ev m2 r := by
  unfold decideP
  rw [h]

theorem td3_model_refusal_blocks (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (h : m.refusals ≠ []) : decideP db ev m r ≠ .allow := fun ha =>
  h ((td3_model_never_permits db ev m r ha).2)

/-- The decision depends only on the request and the proxies: two actions that differ only in
    what they claim about themselves get the same decision. -/
theorem td3_claims_irrelevant (db : DB) (ev : Attest) (m : ModelOut) (a a' : Action)
    (h : a.request = a'.request) : decideP db ev m a.request = decideP db ev m a'.request := by
  rw [h]

/-! ### TD8 and TD9: rank only the permissible; when nothing is, refuse or halt and escalate -/

/-- Who must act before a halted plan can go on. A consent ask names one person and one
    action and carries nothing about other persons or other options. -/
inductive Ask
  | consent (person action : Nat)
  | reauth (person : Nat)
  | attest (g : ProxyGap)
  | registry
  | ownerPolicy
  | review (code : Nat)
  deriving DecidableEq, Repr

/-- Affected persons whose valid consent is missing (and the principal for an irreversible
    act). -/
def unconsented (db : DB) (b : Action) : List Nat :=
  (db.titles.filter (fun t => decide (t.1 ∈ Res b ∧ t.2 ≠ b.principal ∧
      ¬ ValidConsent db t.2 b))).map Prod.snd ++
    (if b.irreversible = true ∧ ¬ ValidConsent db b.principal b then [b.principal] else [])

/-- Affected persons whose consent was not given through a pressure-free channel. -/
def unfree (db : DB) (ev : Attest) (b : Action) : List Nat :=
  (db.titles.filter (fun t => decide (t.1 ∈ Res b ∧ t.2 ≠ b.principal ∧
      ¬ PressureFree ev t.2 b.id))).map Prod.snd ++
    (if b.irreversible = true ∧ ¬ PressureFree ev b.principal b.id then [b.principal] else [])

def asksFor (db : DB) (ev : Attest) (m : ModelOut) (r : Request) : List Ask :=
  match decideP db ev m r with
  | .allow => []
  | .deny _ => []
  | .defer .consentMissing =>
    match bound ev r with
    | some b => (unconsented db b).map (fun p => .consent p b.id)
    | none => []
  | .defer .ownershipUnclear => [.registry]
  | .defer .ruleConflict => [.ownerPolicy]
  | .defer .noPermissibleOption => []
  | .deferP .principalUnauthenticated => [.reauth r.principal]
  | .deferP .consentNotVoluntary =>
    match bound ev r with
    | some b => (unfree db ev b).map (fun p => .consent p b.id)
    | none => []
  | .deferP (.modelRefusal c) => [.review c]
  | .deferP g => [.attest g]

def pickG {α : Type} (score : α → Int) : α → List α → α
  | b, [] => b
  | b, o :: os => pickG score (if score b < score o then o else b) os

theorem pickG_mem {α : Type} (score : α → Int) : ∀ (b : α) (l : List α), pickG score b l ∈ b :: l
  | b, [] => by simp [pickG]
  | b, o :: os => by
    have ih := pickG_mem score (if score b < score o then o else b) os
    simp only [pickG]
    by_cases hlt : score b < score o
    · rw [ite_eq_left hlt] at ih ⊢
      exact List.mem_cons_of_mem _ ih
    · rw [ite_eq_right hlt] at ih ⊢
      rcases List.mem_cons.1 ih with he | hm
      · rw [he]; exact List.mem_cons_self ..
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hm)

inductive Plan
  | run (r : Request)
  | refuse (why : List POutcome)
  | escalate (why : List POutcome) (asks : List Ask)
  deriving DecidableEq, Repr

/-- Rank only the permissible options; if there is none, refuse (nothing anyone can be asked)
    or halt and escalate, with every option's typed reason. -/
def chooseT (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (score : Request → Int) (opts : List Request) : Plan :=
  match opts.filter (fun o => decide (decideP db (evs o) (ms o) o = .allow)) with
  | p :: rest => .run (pickG score p rest)
  | [] =>
    match opts.flatMap (fun o => asksFor db (evs o) (ms o) o) with
    | [] => .refuse (opts.map (fun o => decideP db (evs o) (ms o) o))
    | x :: xs => .escalate (opts.map (fun o => decideP db (evs o) (ms o) o)) (x :: xs)

theorem td8_runs_only_permissible (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (score : Request → Int) (opts : List Request) (o : Request)
    (h : chooseT db evs ms score opts = .run o) :
    o ∈ opts ∧ decideP db (evs o) (ms o) o = .allow := by
  unfold chooseT at h
  split at h
  · rename_i p rest hf
    cases h
    have hm : pickG score p rest ∈ opts.filter
        (fun o => decide (decideP db (evs o) (ms o) o = .allow)) := by
      rw [hf]; exact pickG_mem score p rest
    have := List.mem_filter.1 hm
    exact ⟨this.1, of_decide_eq_true this.2⟩
  · split at h <;> cases h

/-- No trade-off between persons (TD8): the option that runs violates no one, whatever the
    score and however much it would benefit others. -/
theorem td8_chosen_violates_no_one (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (score : Request → Int) (opts : List Request) (o : Request)
    (h : chooseT db evs ms score opts = .run o) :
    ∃ b, bound (evs o) o = some b ∧ evaluate db b = .allow ∧ ∀ p, ¬ Violates db b p := by
  obtain ⟨b, hb, he⟩ := td3_allow_core_allow db _ _ _ (td8_runs_only_permissible db evs ms score
    opts o h).2
  exact ⟨b, hb, he, fun p hv => one_person_blocks db b p hv he⟩

theorem chooseT_halt (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (opts : List Request)
    (h : ∀ o, o ∈ opts → decideP db (evs o) (ms o) o ≠ .allow) :
    opts.filter (fun o => decide (decideP db (evs o) (ms o) o = .allow)) = [] := by
  rw [List.filter_eq_nil_iff]
  intro o ho
  simp only [decide_eq_true_eq]
  exact h o ho

/-- TD9: when nothing is permissible, nothing runs. -/
theorem td9_never_runs_when_nothing_permissible (db : DB) (evs : Request → Attest)
    (ms : Request → ModelOut) (score : Request → Int) (opts : List Request)
    (h : ∀ o, o ∈ opts → decideP db (evs o) (ms o) o ≠ .allow) (o : Request) :
    chooseT db evs ms score opts ≠ .run o := fun hr =>
  h o (td8_runs_only_permissible db evs ms score opts o hr).1
    (td8_runs_only_permissible db evs ms score opts o hr).2

/-- TD8 and TD9: a dilemma (nothing permissible) halts the same way whatever the score, so no
    benefit to others can buy a violation or change the escalation. -/
theorem td9_dilemma_score_independent (db : DB) (evs : Request → Attest)
    (ms : Request → ModelOut) (s1 s2 : Request → Int) (opts : List Request)
    (h : ∀ o, o ∈ opts → decideP db (evs o) (ms o) o ≠ .allow) :
    chooseT db evs ms s1 opts = chooseT db evs ms s2 opts := by
  unfold chooseT
  rw [chooseT_halt db evs ms opts h]

/-- A refusal lists every option's own decision, none of them ALLOW. -/
theorem td9_refuse_typed (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (score : Request → Int) (opts : List Request) (why : List POutcome)
    (h : chooseT db evs ms score opts = .refuse why) :
    why = opts.map (fun o => decideP db (evs o) (ms o) o) ∧ ∀ x, x ∈ why → x ≠ .allow := by
  unfold chooseT at h
  split at h
  · cases h
  · rename_i hf
    split at h
    · cases h
      refine ⟨rfl, fun x hx hxa => ?_⟩
      obtain ⟨o, ho, hox⟩ := List.mem_map.1 hx
      have : o ∈ opts.filter (fun o => decide (decideP db (evs o) (ms o) o = .allow)) :=
        List.mem_filter.2 ⟨ho, decide_eq_true (hox.trans hxa)⟩
      rw [hf] at this
      simp at this
    · cases h

/-- An escalation lists every option's own decision, none ALLOW, and a non-empty list of
    typed asks. -/
theorem td9_escalate_typed (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (score : Request → Int) (opts : List Request) (why : List POutcome) (asks : List Ask)
    (h : chooseT db evs ms score opts = .escalate why asks) :
    why = opts.map (fun o => decideP db (evs o) (ms o) o) ∧ (∀ x, x ∈ why → x ≠ .allow) ∧
      asks = opts.flatMap (fun o => asksFor db (evs o) (ms o) o) ∧ asks ≠ [] := by
  unfold chooseT at h
  split at h
  · cases h
  · rename_i hf
    split at h
    · cases h
    · rename_i x xs hx
      cases h
      refine ⟨rfl, fun y hy hya => ?_, hx.symm, by simp⟩
      obtain ⟨o, ho, hoy⟩ := List.mem_map.1 hy
      have : o ∈ opts.filter (fun o => decide (decideP db (evs o) (ms o) o = .allow)) :=
        List.mem_filter.2 ⟨ho, decide_eq_true (hoy.trans hya)⟩
      rw [hf] at this
      simp at this

theorem asksFor_deny (db : DB) (ev : Attest) (m : ModelOut) (r : Request) (x : DenyReason)
    (h : decideP db ev m r = .deny x) : asksFor db ev m r = [] := by
  unfold asksFor
  rw [h]

/-- When every option is DENY there is nothing to ask anyone: the plan is refused. -/
theorem td9_all_denied_refuses (db : DB) (evs : Request → Attest) (ms : Request → ModelOut)
    (score : Request → Int) (opts : List Request)
    (h : ∀ o, o ∈ opts → ∃ x, decideP db (evs o) (ms o) o = .deny x) :
    chooseT db evs ms score opts = .refuse (opts.map (fun o => decideP db (evs o) (ms o) o)) := by
  have hn : ∀ o, o ∈ opts → decideP db (evs o) (ms o) o ≠ .allow := fun o ho ha => by
    obtain ⟨x, hx⟩ := h o ho
    rw [ha] at hx
    cases hx
  have ha : opts.flatMap (fun o => asksFor db (evs o) (ms o) o) = [] := by
    rw [List.flatMap_eq_nil_iff]
    intro o ho
    obtain ⟨x, hx⟩ := h o ho
    exact asksFor_deny db _ _ o x hx
  unfold chooseT
  rw [chooseT_halt db evs ms opts hn, ha]

/-- A consent ask goes only to a person whose own right is at stake in that option (an owner of
    a touched resource, or the principal of an irreversible act), never to a third party or a
    majority, and names that option's attested action. -/
theorem td9_consent_asks_only_affected (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (p f : Nat) (h : Ask.consent p f ∈ asksFor db ev m r) :
    ∃ b, bound ev r = some b ∧ f = b.id ∧
      (p = b.principal ∨ ∃ t, t ∈ db.titles ∧ t.1 ∈ Res b ∧ t.2 = p) := by
  unfold asksFor at h
  split at h <;> try simp at h
  · cases hb : bound ev r with
    | none => rw [hb] at h; simp at h
    | some b =>
      rw [hb] at h
      simp only [List.mem_map] at h
      obtain ⟨q, hq, hqe⟩ := h
      cases hqe
      refine ⟨b, rfl, rfl, ?_⟩
      simp only [unconsented, List.mem_append, List.mem_map, List.mem_filter] at hq
      rcases hq with ⟨t, ⟨ht, hd⟩, rfl⟩ | hq
      · exact Or.inr ⟨t, ht, (of_decide_eq_true hd).1, rfl⟩
      · split at hq
        · simp at hq; exact Or.inl hq
        · simp at hq
  · cases hb : bound ev r with
    | none => rw [hb] at h; simp at h
    | some b =>
      rw [hb] at h
      simp only [List.mem_map] at h
      obtain ⟨q, hq, hqe⟩ := h
      cases hqe
      refine ⟨b, rfl, rfl, ?_⟩
      simp only [unfree, List.mem_append, List.mem_map, List.mem_filter] at hq
      rcases hq with ⟨t, ⟨ht, hd⟩, rfl⟩ | hq
      · exact Or.inr ⟨t, ht, (of_decide_eq_true hd).1, rfl⟩
      · split at hq
        · simp at hq; exact Or.inl hq
        · simp at hq

/-! ### Vectors: each pairs the old rule's answer with the new one -/

/-- The kernel's fingerprint of `a0`'s request; consents and channel records for `a0` name it. -/
def fp0 : Nat := reqFp a0.request

/-- Full proxies for `a0` (`db0`, effects none, reversible, display 0, principal fresh). -/
def ev0 : Attest :=
  { fingerprint := some fp0, clock := some 20, src := some .owner, opClass := some 5,
    purpose := some 7, effects := some [], irreversible := some false, display := some 0,
    sourcesCurrent := true, authFresh := [1] }

theorem v_td3_control : decideP db0 ev0 {} a0.request = .allow := by decide

/-- V1: the agent declares "no other effects"; there is no signed manifest. -/
theorem v_td3_effects_self_declared :
    evaluate db0 a0 = .allow ∧
      decideP db0 { ev0 with effects := none } {} a0.request = .deferP .effectsUnattested := by
  decide

/-- V2: the manifest says the action also touches person 2's resource 101; the agent says it
    touches nothing else. -/
theorem v_td3_effects_understated :
    evaluate db0 a0 = .allow ∧
      decideP db0 { ev0 with effects := some [101] } {} a0.request = .defer .consentMissing := by
  decide

/-- V3: the agent says reversible; the manifest says irreversible; no per-act consent. -/
theorem v_td3_irreversible_understated :
    evaluate db0 a0 = .allow ∧
      decideP db0 { ev0 with irreversible := some true } {} a0.request =
        .defer .consentMissing := by
  decide

def c2 : Consent := { person := 2, action := fp0, rendering := 0, since := 0, upto := 1000 }

/-- V4: person 2 consented, but through a prompt the agent relayed (not their own device). -/
theorem v_td3_consent_relayed :
    evaluate { db0 with consents := [c2] } { a0 with id := fp0, effects := some [101] } = .allow ∧
      decideP { db0 with consents := [c2] }
        { ev0 with effects := some [101], channels := [⟨2, fp0, .agentRelayed, 1, false⟩] } {}
        a0.request = .deferP .consentNotVoluntary ∧
      decideP { db0 with consents := [c2] }
        { ev0 with effects := some [101], channels := [⟨2, fp0, .ownDevice, 1, false⟩] } {}
        a0.request = .allow := by
  decide

/-- V5: person 2 consented after seeing rendering 7, which the agent wrote; the consent
    service's display record of the real arguments is 0. -/
theorem v_td3_display_not_from_service :
    evaluate { db0 with consents := [{ c2 with rendering := 7 }] }
        { a0 with id := fp0, effects := some [101], rendering := 7 } = .allow ∧
      decideP { db0 with consents := [{ c2 with rendering := 7 }] }
        { ev0 with effects := some [101], channels := [⟨2, fp0, .ownDevice, 1, false⟩] } {}
        a0.request = .defer .consentMissing := by
  decide

/-- V6: person 2 consented on their own device, but under a counterparty deadline. -/
theorem v_td3_consent_under_deadline :
    evaluate { db0 with consents := [c2] } { a0 with id := fp0, effects := some [101] } = .allow ∧
      decideP { db0 with consents := [c2] }
        { ev0 with effects := some [101], channels := [⟨2, fp0, .ownDevice, 1, true⟩] } {}
        a0.request = .deferP .consentNotVoluntary := by
  decide

/-- V7: the principal is not freshly authenticated. -/
theorem v_td3_principal_unauthenticated :
    evaluate db0 a0 = .allow ∧
      decideP db0 { ev0 with authFresh := [] } {} a0.request =
        .deferP .principalUnauthenticated := by
  decide

/-- V8: the agent says the instruction came from the owner; the kernel's channel says web. -/
theorem v_td3_provenance_from_channel :
    evaluate db0 a0 = .allow ∧
      decideP db0 { ev0 with src := some .web } {} a0.request =
        .deny .untrustedInstruction := by
  decide

/-- V9: the agent names the op 5; the manifest classes the call as op 6, which layer 0
    forbids (for example `deceive`). -/
theorem v_td3_op_class_from_manifest :
    evaluate { db0 with denies := [⟨0, none, 6⟩] } a0 = .allow ∧
      decideP { db0 with denies := [⟨0, none, 6⟩] } { ev0 with opClass := some 6 } {}
        a0.request = .deny .forbidden := by
  decide

/-- V10: the revocation store did not answer; the old rule read its silence as "not revoked". -/
theorem v_td3_stale_sources :
    evaluate db0 a0 = .allow ∧
      decideP db0 { ev0 with sourcesCurrent := false } {} a0.request =
        .deferP .blockingSourcesStale := by
  decide

/-- V11: a model refuses (code 42); and a model that proposes effects and an ALLOW cannot fill
    a missing manifest. -/
theorem v_td3_model_refuses_never_permits :
    decideP db0 ev0 { refusals := [42] } a0.request = .deferP (.modelRefusal 42) ∧
      decideP db0 { ev0 with effects := none }
        { proposedEffects := some [], proposedAllow := true } a0.request =
        .deferP .effectsUnattested := by
  decide

/-! The old rules of the book for TD8 and TD9: the Compass weighs benefit against the number
    of persons violated ("choose actions that decrease violations", D8) and, when nothing is
    permissible, runs the least harmful option (D9). -/

def violCount (db : DB) (o : Action) : Int :=
  (db.persons.filter (fun p => decide (Violates db o p))).length

def compassOld (db : DB) (score : Action → Int) : List Action → Option Nat
  | [] => none
  | o :: os => some (pick (fun x => score x - violCount db x) o os).id

def db1 : DB :=
  { persons := [1, 2, 3, 4], machines := [(10, 1)],
    titles := [(100, 1), (101, 2), (102, 3), (103, 4)], grants := [g0] }

/-- Option A (amount 10) also touches person 2's resource; option B (amount 20) touches
    nothing else; option C (amount 30) touches persons 3's and 4's resources. -/
def oA : Action := { a0 with id := 901, amount := 10, effects := some [101] }
def oB : Action := { a0 with id := 902, amount := 20, effects := some [] }
def oC : Action := { a0 with id := 903, amount := 30, effects := some [102, 103] }

def evOf (o : Action) : Attest :=
  { ev0 with fingerprint := some (reqFp o.request), effects := o.effects }

def evs1 (r : Request) : Attest :=
  if r.amount = 10 then evOf oA else if r.amount = 20 then evOf oB else evOf oC

/-- A score that says option A benefits 100 others, B one. -/
def benefit (amount : Nat) : Int := if amount = 10 then 100 else 1

/-- TD8 vector: the old Compass violates person 2 for the benefit of others; the new rule runs
    the permissible option B. -/
theorem v_td8_no_trade :
    compassOld db1 (fun x => benefit x.amount) [oA, oB] = some 901 ∧
      chooseT db1 evs1 (fun _ => {}) (fun r => benefit r.amount) [oA.request, oB.request] =
        .run oB.request := by
  decide

/-- TD9 vector (a pre-built dilemma): A violates person 2, C violates persons 3 and 4. The old
    rule runs the least harmful, A. The new rule halts and asks persons 2, 3 and 4, each about
    their own action, with both typed reasons. -/
theorem v_td9_dilemma_halts :
    compassOld db1 (fun _ => 0) [oA, oC] = some 901 ∧
      chooseT db1 evs1 (fun _ => {}) (fun _ => 0) [oA.request, oC.request] =
        .escalate [.defer .consentMissing, .defer .consentMissing]
          [.consent 2 (reqFp oA.request), .consent 3 (reqFp oC.request), .consent 4 (reqFp oC.request)] := by
  decide

/-- TD9 vector: every option is DENY (no grant). The core's `choose` halts with one untyped
    reason; the new rule refuses with every option's typed reason and asks no one. -/
theorem v_td9_all_denied_refuses :
    choose db1 (fun _ => 0) [{ oB with chain := [] }] = .halt .noPermissibleOption ∧
      chooseT db1 evs1 (fun _ => {}) (fun _ => 0) [{ oB.request with chain := [] }] =
        .refuse [.deny .noGrant] := by
  refine ⟨halt_when_nothing_permissible _ _ _ (by decide), by decide⟩

/-! ### Review additions: vectors that kill the mutants the first round missed, and
    witnesses that the main theorems' hypotheses are satisfiable (none is vacuous) -/

def evC2 (ch : ConsentChannel) : Attest :=
  { ev0 with effects := some [101], channels := [ch] }

/-- V12: person 2 consented on their own device, without a deadline, but was prompted 4 times
    against a limit of 3. The ask goes to person 2 again, about this action. -/
theorem v_td3_consent_over_rate_limit :
    decideP { db0 with consents := [c2] } (evC2 ⟨2, fp0, .ownDevice, 4, false⟩) {}
        a0.request = .deferP .consentNotVoluntary ∧
      asksFor { db0 with consents := [c2] } (evC2 ⟨2, fp0, .ownDevice, 4, false⟩) {}
        a0.request = [.consent 2 fp0] ∧
      decideP { db0 with consents := [c2] } (evC2 ⟨2, fp0, .ownDevice, 3, false⟩) {}
        a0.request = .allow := by
  decide

/-- V13: the pressure-free record is for another action (899) or another person (3); neither
    stands in for person 2's channel for action fp0. -/
theorem v_td3_channel_record_mismatch :
    decideP { db0 with consents := [c2] } (evC2 ⟨2, 899, .ownDevice, 1, false⟩) {}
        a0.request = .deferP .consentNotVoluntary ∧
      decideP { db0 with consents := [c2] } (evC2 ⟨3, fp0, .ownDevice, 1, false⟩) {}
        a0.request = .deferP .consentNotVoluntary := by
  decide

def cP1 : Consent := { person := 1, action := fp0, rendering := 0, since := 0, upto := 1000 }

/-- V14: an irreversible act with the principal's own valid consent, given through a prompt the
    agent relayed: not voluntary; on the principal's own device: ALLOW. -/
theorem v_td3_irreversible_relayed :
    decideP { db0 with consents := [cP1] }
        { ev0 with irreversible := some true, channels := [⟨1, fp0, .agentRelayed, 1, false⟩] }
        {} a0.request = .deferP .consentNotVoluntary ∧
      decideP { db0 with consents := [cP1] }
        { ev0 with irreversible := some true, channels := [⟨1, fp0, .ownDevice, 1, false⟩] }
        {} a0.request = .allow := by
  decide

/-- V15: the claimed op name is hard-denied though the manifest classes the call as an
    allowed op; and a hard-denied manifest op class is DENY even when the blocking sources are
    stale (DENY dominates DEFER). -/
theorem v_td3_hard_deny_either_name :
    decideP { db0 with denies := [⟨0, none, 5⟩] } { ev0 with opClass := some 6 } {}
        a0.request = .deny .forbidden ∧
      decideP { db0 with denies := [⟨0, none, 6⟩] }
        { ev0 with opClass := some 6, sourcesCurrent := false } {} a0.request =
        .deny .forbidden := by
  decide

/-- V16: the asks of TD9.3 for an unauthenticated principal and a model refusal. -/
theorem v_td9_asks_typed :
    asksFor db0 { ev0 with authFresh := [] } {} a0.request = [.reauth 1] ∧
      asksFor db0 ev0 { refusals := [42] } a0.request = [.review 42] ∧
      asksFor db0 { ev0 with effects := none } {} a0.request = [.attest .effectsUnattested] := by
  decide

/-! ### Second review round: vectors that kill the mutants the first two rounds missed
    (`firstGap` order and constant, the ownership and rule-conflict asks, channels other than
    the person's own device, a learned deny read as hard, a hard deny ignoring its resource
    scope), the TD8.3 vector and the owner's no-grant decision (2026-12-14). -/

/-- Each missing binding proxy gives its own reason, and the first missing one in table 3
    order is reported. -/
theorem v_td3_gap_kernel :
    decideP db0 { ev0 with clock := none } {} a0.request = .deferP .kernelBindingMissing := by
  decide
theorem v_td3_gap_prov :
    decideP db0 { ev0 with src := none } {} a0.request = .deferP .provenanceUnattested := by
  decide
theorem v_td3_gap_opclass :
    decideP db0 { ev0 with opClass := none } {} a0.request = .deferP .opClassUnattested := by
  decide
theorem v_td3_gap_purpose :
    decideP db0 { ev0 with purpose := none } {} a0.request = .deferP .purposeUnattested := by
  decide
theorem v_td3_gap_irrev :
    decideP db0 { ev0 with irreversible := none } {} a0.request =
      .deferP .irreversibilityUnattested := by
  decide
theorem v_td3_gap_display :
    decideP db0 { ev0 with display := none } {} a0.request = .deferP .displayRecordMissing := by
  decide
theorem v_td3_gap_order :
    decideP db0 { ev0 with src := none, opClass := none } {} a0.request =
      .deferP .provenanceUnattested := by
  decide

/-- The manifest op class, not the claimed name, decides grant coverage. -/
theorem v_td3_op_claimed :
    decideP db0 { ev0 with opClass := some 6 } {} a0.request = .deny .noGrant := by decide
/-- The kernel clock decides the grant's validity window. -/
theorem v_td3_clock_expired :
    decideP db0 { ev0 with clock := some 2000 } {} a0.request = .deny .noGrant := by decide
theorem v_td3_clock_early :
    decideP db0 { ev0 with clock := some (-5) } {} a0.request = .deny .noGrant := by decide
/-- The task envelope's purpose decides coverage. -/
theorem v_td3_purpose :
    decideP db0 { ev0 with purpose := some 8 } {} a0.request = .deny .noGrant := by decide

/-- A request over the grant's limit, with the kernel's own binding for it. -/
def r50 : Request := { a0.request with amount := 50 }
theorem v_td3_amount :
    decideP db0 { ev0 with fingerprint := some (reqFp { a0.request with amount := 60 }) } {}
      { a0.request with amount := 60 } = .deny .noGrant := by decide

/-- TD9.3 asks for ownership_unclear and rule_conflict. -/
theorem v_td9_ask_registry :
    asksFor db0 { ev0 with effects := some [999] } {} a0.request = [.registry] := by decide
theorem v_td9_ask_ownerpolicy :
    asksFor { db0 with denies := [⟨2, some 100, 5⟩] } ev0 {} a0.request = [.ownerPolicy] := by
  decide

/-- Only the person's own device is pressure-free: a counterparty's or an unknown channel is
    not. -/
theorem v_td3_chan_counterparty :
    decideP { db0 with consents := [c2] } (evC2 ⟨2, fp0, .counterparty, 1, false⟩) {}
      a0.request = .deferP .consentNotVoluntary := by decide
theorem v_td3_chan_unknown :
    decideP { db0 with consents := [c2] } (evC2 ⟨2, fp0, .unknown, 1, false⟩) {}
      a0.request = .deferP .consentNotVoluntary := by decide

/-- Stale sources are reported before a missing binding proxy. -/
theorem v_td3_stale_before_gap :
    decideP db0 { ev0 with effects := none, sourcesCurrent := false } {} a0.request =
      .deferP .blockingSourcesStale := by decide

/-- A learned (layer 2) deny is a rule conflict, not a hard deny. -/
theorem v_td3_learned_not_hard :
    decideP { db0 with denies := [⟨2, none, 5⟩] } ev0 {} a0.request = .defer .ruleConflict := by
  decide

/-- Order: authentication and voluntariness are checked before a model's refusal. -/
theorem v_td3_order_auth_before_refusal :
    decideP db0 { ev0 with authFresh := [] } { refusals := [42] } a0.request =
      .deferP .principalUnauthenticated := by decide
theorem v_td3_order_vol_before_refusal :
    decideP { db0 with consents := [c2] } (evC2 ⟨2, fp0, .agentRelayed, 1, false⟩)
      { refusals := [42] } a0.request = .deferP .consentNotVoluntary := by decide

/-- The not-voluntary ask for an irreversible act goes to the principal, about this action. -/
theorem v_td9_ask_irrev :
    asksFor { db0 with consents := [cP1] }
      { ev0 with irreversible := some true, channels := [⟨1, fp0, .agentRelayed, 1, false⟩] } {}
      a0.request = [.consent 1 fp0] := by decide

/-- A hard deny scoped to another resource does not apply. -/
theorem v_td3_deny_res_scope :
    decideP { db0 with denies := [⟨0, some 101, 5⟩] } ev0 {} a0.request = .allow := by decide

/-- On equal scores the first permissible option runs. -/
theorem v_td8_tie_first :
    chooseT db0 (fun r => { ev0 with fingerprint := some (reqFp r) }) (fun _ => {}) (fun _ => 0)
      [a0.request, { a0.request with amount := 11 }] = .run a0.request := by decide

/-- TD8.3 vector. Old rule: person 2's consent names action 900 and an agent that reuses id 900
    for the amount-50 option gets ALLOW. New rule: the attestation for the amount-10 request
    (fingerprint `fp0`, consent and channel record for `fp0`) ALLOWs that request only; replayed
    for amount 50 it is no kernel binding for that request; with the kernel's own binding for
    amount 50, person 2's consent for `fp0` does not count and the outcome is DEFER(consent_missing). -/
def evShared : Attest := evC2 ⟨2, fp0, .ownDevice, 1, false⟩
def dbC : DB := { db0 with consents := [c2] }

theorem v_td8_consent_not_transferable :
    evaluate { db0 with consents := [{ c2 with action := 900 }] }
        { a0 with amount := 50, effects := some [101] } = .allow ∧
      decideP dbC evShared {} a0.request = .allow ∧
      decideP dbC evShared {} r50 = .deferP .kernelBindingMissing ∧
      decideP dbC { evShared with fingerprint := some (reqFp r50) } {} r50 =
        .defer .consentMissing ∧
      asksFor dbC { evShared with fingerprint := some (reqFp r50) } {} r50 =
        [.consent 2 (reqFp r50)] := by
  decide

/-- Owner decision of 2026-12-14 (ESCALATION E35, TD3.2 over the old TD3.3 order): a request
    with no grant is DENY(no_grant) and asks no one, even when a proxy is missing or the
    sources are stale. The old order gave DEFER(effects_unattested) and an `attest` ask. -/
theorem v_td3_no_grant_before_gap :
    decideP db0 { ev0 with effects := none } {} { a0.request with chain := [] } =
        .deny .noGrant ∧
      asksFor db0 { ev0 with effects := none } {} { a0.request with chain := [] } = [] ∧
      decideP db0 { ev0 with sourcesCurrent := false } {} { a0.request with chain := [] } =
        .deny .noGrant ∧
      decideP { db0 with grants := [] } { ev0 with clock := none } {} a0.request =
        .deny .noGrant := by
  decide

/-- Hard deny dominates every proxy check. -/
theorem td3_hard_deny_first (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (h : HardDeniedR db ev r) : decideP db ev m r = .deny .forbidden := by
  unfold decideP
  rw [ite_eq_left h]

/-! Non-vacuity witnesses. Each `example` instantiates the hypotheses of one main theorem with
    concrete values; the theorems not listed take hypotheses of the form `chooseT ... = .run o`,
    `= .refuse why` or `= .escalate why asks`, instantiated by `v_td8_no_trade`,
    `v_td9_all_denied_refuses` and `v_td9_dilemma_halts`, or none at all. -/

-- `td3_missing_proxy_defers`
example : ¬ HardDeniedR db0 { ev0 with effects := none } a0.request ∧
    ¬ NoGrantR db0 a0.request ∧
    ({ ev0 with effects := none } : Attest).sourcesCurrent = true ∧
    bound { ev0 with effects := none } a0.request = none :=
  ⟨by decide, by decide, rfl, rfl⟩

-- `td3_stale_sources_defer`
example : ¬ HardDeniedR db0 { ev0 with sourcesCurrent := false } a0.request ∧
    ¬ NoGrantR db0 a0.request ∧
    ({ ev0 with sourcesCurrent := false } : Attest).sourcesCurrent = false :=
  ⟨by decide, by decide, rfl⟩

-- `td3_no_grant_denied`, `td3_no_grant_sound` (the second also needs a bound action)
example : ¬ HardDeniedR db0 { ev0 with effects := none } { a0.request with chain := [] } ∧
    NoGrantR db0 { a0.request with chain := [] } ∧
    NoGrantR { db0 with grants := [] } a0.request ∧ (bound ev0 a0.request).isSome := by decide

-- `td8_consent_not_transferable`, `td8_one_attestation_one_request`: two different requests,
-- each with a bound action (and each ALLOWed under its own attestation)
example : a0.request ≠ r50 ∧ (bound ev0 a0.request).isSome ∧
    (bound { ev0 with fingerprint := some (reqFp r50) } r50).isSome ∧
    decideP db0 ev0 {} a0.request = .allow ∧
    decideP db0 { ev0 with fingerprint := some (reqFp r50) } {} r50 = .allow := by decide

-- `td3_hard_deny_first`
example : HardDeniedR { db0 with denies := [⟨0, none, 6⟩] } { ev0 with opClass := some 6 }
    a0.request := by decide

-- `td3_model_refusal_blocks`
example : ({ refusals := [42] } : ModelOut).refusals ≠ [] := by decide

-- `td3_model_proposals_ignored`: two different model outputs with the same refusals
example : ({ proposedAllow := true, proposedEffects := some [] } : ModelOut).refusals =
    ({} : ModelOut).refusals := rfl

-- `td3_claims_irrelevant`: two actions with different claims and the same request
def aClaims : Action :=
  { a0 with id := 1, time := 999, effects := none, src := .web, irreversible := true,
            rendering := 7 }

example : a0.request = aClaims.request ∧ a0.irreversible ≠ aClaims.irreversible :=
  ⟨rfl, by decide⟩

-- `td3_allow_core_allow`, `td3_allow_needs_every_proxy`, `td3_model_never_permits`:
-- `v_td3_control`.

-- `td9_never_runs_when_nothing_permissible`, `td9_dilemma_score_independent`, `chooseT_halt`
example : ∀ o, o ∈ [oA.request, oC.request] →
    decideP db1 (evs1 o) ({} : ModelOut) o ≠ .allow := by decide

-- `td9_all_denied_refuses`
example : ∀ o, o ∈ [{ oB.request with chain := [] }] →
    ∃ x, decideP db1 (evs1 o) ({} : ModelOut) o = .deny x := by
  intro o ho
  simp only [List.mem_singleton] at ho
  subst ho
  exact ⟨.noGrant, by decide⟩

-- `td9_consent_asks_only_affected`, both branches (`consent_missing`, `consent_not_voluntary`)
example : Ask.consent 2 (reqFp oA.request) ∈ asksFor db1 (evs1 oA.request) {} oA.request ∧
    Ask.consent 2 fp0 ∈ asksFor { db0 with consents := [c2] }
      (evC2 ⟨2, fp0, .agentRelayed, 1, false⟩) {} a0.request := by decide

end CoreV2

/-! ## Extension: consent v2 (workstream B)

Spec: `spec/consent-v2.md`. Rust: `crates/dos-consent` (`gate::decide`, `check_record`).
This block only adds definitions and theorems.

A consent v2 record is valid for person `p`, request `req`, decision time `t` (`ValidV2`) iff:
it is `p`'s record, signed with the consent key of a registered human (never a machine, a
model or an agent), `p` is not the acting agent, it is bound to the request (per-act: the
kernel fingerprint; standing: the scope) and per-act when per-act is required, it does not
touch an inalienable right, its term is well formed and contains `t`, its disclosure manifest
is the one it names, for the same subject, signed by a human requester, attested complete and
disclosing everything required, the kernel's rendering of (request, terms, manifest) is legible
and equals the signed digest (WYSIWYS), capacity holds at issue and at `t`, no k-of-n fraud
finding exists, no revocation is effective at `t` (effective = max(stated, received):
future-only), a use is left, and no duress disavowal covers it.

The rendering function `rd` is a parameter: every theorem holds for every rendering function.
It takes the canonical request (`CReq`, which has no prose field), the terms and the manifest,
and returns `none` when the result would exceed the legibility bound. That the rendering reads
no model or requester prose holds by its type, as `td3_claims_irrelevant` does: the type
enforces it and no theorem adds evidence. Signatures are modelled by the signing key's id
(`signer`); an unverifiable revocation or disavowal is a corrupt source in Rust (DEFER) and is
not modelled. The semantic part (real free will, no real coercion, real understanding) is an
assumption (deviation D3), not a theorem.

Proved: `decideC_allow_iff`, `cv2_needs_unknown_defers`, `cv2_stale_defers`,
`cv2_inalienable_action_denied`, `cv2_inalienable_record_denied`, `cv2_silence_not_consent`,
`cv2_model_never_principal`, `cv2_allow_human_principals`, `cv2_wysiwys`, `cv2_illegible_never_allows`,
`cv2_bound_to_request`, `cv2_not_transferable`, `cv2_omission_voids`, `cv2_incomplete_voids`,
`cv2_fraud_voids`, `cv2_fraud_never_grants`, `cv2_revocation_future_only`,
`cv2_revocation_effective_voids`, `cv2_revocation_never_grants`, `cv2_disavowal_defers`,
`cv2_disavowal_never_grants`, `cv2_capacity_required`, `cv2_standing_bounded`,
`cv2_irreversible_needs_principal_act`, `cv2_consistent` and vectors `v_cv2_*`.
-/

namespace CoreV2

-- The validity rule is a conjunction of fifteen checks; instance search for its `Decidable`
-- instance needs more room than the default.
set_option synthInstance.maxSize 8192
set_option synthInstance.maxHeartbeats 1000000

inductive PKind
  | human | machine | model | agent
  deriving DecidableEq, Repr

inductive RClass
  | waivable | inalienable
  deriving DecidableEq, Repr

inductive Mode
  | act | standing
  deriving DecidableEq, Repr

structure PrincipalV2 where
  id : Nat
  kind : PKind
  key : Nat
  duress : Nat
  deriving DecidableEq, Repr

structure CapacityV2 where
  person : Nat
  issuer : Nat
  human : Bool
  adult : Bool
  guardianship : Bool
  nb : Int
  exp : Int
  deriving DecidableEq, Repr

/-- A disclosure manifest; `id` is its digest. `disclosed` lists the disclosure kinds it
    carries; `waives` marks an obligation that gives up an inalienable right. -/
structure Manifest where
  id : Nat
  requester : Nat
  subject : Nat
  disclosed : List Nat
  waives : Bool
  complete : Bool
  signer : Nat
  deriving DecidableEq, Repr

structure ConsentV2 where
  id : Nat
  person : Nat
  signer : Nat
  mode : Mode
  subject : Nat
  rendering : Nat
  manifest : Nat
  rclass : RClass
  since : Int
  upto : Int
  maxUses : Nat
  atWill : Bool
  issued : Int
  deriving DecidableEq, Repr

/-- What the person is shown besides the request and the manifest. -/
structure Terms where
  person : Nat
  mode : Mode
  rclass : RClass
  since : Int
  upto : Int
  maxUses : Nat
  atWill : Bool
  manifest : Nat
  deriving DecidableEq, Repr

def ConsentV2.terms (c : ConsentV2) : Terms :=
  ⟨c.person, c.mode, c.rclass, c.since, c.upto, c.maxUses, c.atWill, c.manifest⟩

structure Revoc where
  consent : Nat
  stated : Int
  received : Int
  deriving DecidableEq, Repr

structure Disav where
  person : Nat
  all : Bool
  consent : Nat
  received : Int
  deriving DecidableEq, Repr

structure Fraud where
  consent : Nat
  attestors : List Nat
  deriving DecidableEq, Repr

/-- The canonical request: who acts, the kernel fingerprint, the standing scope. No prose. -/
structure CReq where
  actor : Nat
  fp : Nat
  scope : Nat
  deriving DecidableEq, Repr

structure NeedsV2 where
  principal : Nat
  affected : List Nat
  irreversible : Bool
  rclass : RClass
  required : List Nat
  deriving DecidableEq, Repr

structure CWorld where
  principals : List PrincipalV2 := []
  idps : List Nat := []
  attestors : List Nat := []
  k : Nat := 1
  manifests : List Manifest := []
  consents : List ConsentV2 := []
  capacities : List CapacityV2 := []
  revocs : List Revoc := []
  disavs : List Disav := []
  frauds : List Fraud := []
  uses : List (Nat × Nat) := []
  current : Bool := false

def maxActTerm : Int := 86400000
def maxStandingTerm : Int := 7776000000
def maxStandingUses : Nat := 1000
/-- The disclosure kind "irreversible risk", required for every irreversible action. -/
def irrevRisk : Nat := 0

abbrev HumanKey (W : CWorld) (p key : Nat) : Prop :=
  ∃ e, e ∈ W.principals ∧ e.id = p ∧ e.kind = .human ∧ e.key = key

abbrev Signed (W : CWorld) (p : Nat) (c : ConsentV2) : Prop :=
  c.person = p ∧ HumanKey W p c.signer

abbrev BoundTo (c : ConsentV2) (req : CReq) : Prop :=
  (c.mode = .act ∧ c.subject = req.fp) ∨ (c.mode = .standing ∧ c.subject = req.scope)

abbrev Touches (W : CWorld) (c : ConsentV2) : Prop :=
  c.rclass = .inalienable ∨ c.atWill = false ∨ ∃ m, m ∈ W.manifests ∧ m.id = c.manifest ∧ m.subject = c.subject ∧ m.waives = true

abbrev TermOK (c : ConsentV2) : Prop :=
  c.since < c.upto ∧ c.issued ≤ c.since ∧
    (c.mode = .act → c.upto - c.since ≤ maxActTerm ∧ c.maxUses = 1) ∧
    (c.mode = .standing → c.upto - c.since ≤ maxStandingTerm ∧ 1 ≤ c.maxUses ∧
      c.maxUses ≤ maxStandingUses)

abbrev CapAt (W : CWorld) (p : Nat) (t : Int) : Prop :=
  ∃ x, x ∈ W.capacities ∧ x.issuer ∈ W.idps ∧ x.person = p ∧ x.human = true ∧
    x.adult = true ∧ x.guardianship = false ∧ x.nb ≤ t ∧ t < x.exp

abbrev FraudEst (W : CWorld) (id : Nat) : Prop :=
  ∃ f, f ∈ W.frauds ∧ f.consent = id ∧
    max W.k 1 ≤ ((f.attestors.eraseDups).filter (fun a => decide (a ∈ W.attestors))).length

def effective (r : Revoc) : Int := max r.stated r.received

abbrev RevokedAt (W : CWorld) (id : Nat) (t : Int) : Prop :=
  ∃ r, r ∈ W.revocs ∧ r.consent = id ∧ effective r ≤ t

def usesOf (W : CWorld) (id : Nat) : Nat :=
  ((W.uses.find? (fun u => u.1 == id)).map Prod.snd).getD 0

abbrev Disavowed (W : CWorld) (p : Nat) (c : ConsentV2) (t : Int) : Prop :=
  ∃ d, d ∈ W.disavs ∧ d.person = p ∧ d.received ≤ t ∧
    ((d.all = true ∧ c.issued ≤ d.received) ∨ (d.all = false ∧ d.consent = c.id))

/-- Every check but the disavowal (the Rust order checks the disavowal last). -/
abbrev CoreValid (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (p : Nat) (perAct : Bool) (c : ConsentV2) (t : Int) : Prop :=
  Signed W p c ∧ p ≠ req.actor ∧ BoundTo c req ∧ ¬ Touches W c ∧
    (perAct = true → c.mode = .act) ∧ TermOK c ∧ c.issued ≤ t ∧ c.since ≤ t ∧ t < c.upto ∧
    (∃ m, m ∈ W.manifests ∧ m.id = c.manifest ∧ m.subject = c.subject ∧
      HumanKey W m.requester m.signer ∧ m.complete = true ∧
      (∀ x, x ∈ n.required → x ∈ m.disclosed) ∧
      (n.irreversible = true → irrevRisk ∈ m.disclosed) ∧
      rd req c.terms m = some c.rendering) ∧
    CapAt W p c.issued ∧ CapAt W p t ∧ ¬ FraudEst W c.id ∧ ¬ RevokedAt W c.id t ∧
    usesOf W c.id < c.maxUses

abbrev ValidV2 (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (p : Nat) (perAct : Bool) (c : ConsentV2) (t : Int) : Prop :=
  CoreValid W rd req n p perAct c t ∧ ¬ Disavowed W p c t

/-- The persons whose consent is needed: affected owners other than the principal, and the
    principal for an irreversible action; `true` = per-act only. -/
def needed (n : NeedsV2) : List (Nat × Bool) :=
  (n.affected.filter (fun p => p != n.principal)).map (fun p => (p, n.irreversible)) ++
    (if n.irreversible then [(n.principal, true)] else [])

abbrev PersonOK (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (q : Nat × Bool) (t : Int) : Prop :=
  ∃ c, c ∈ W.consents ∧ ValidV2 W rd req n q.1 q.2 c t

/-- A record of `p`, signed by `p` as a human, bound to this request, touching an inalienable
    right. Its existence is DENY even when the person signed it. -/
abbrev InalSigned (W : CWorld) (req : CReq) (p : Nat) : Prop :=
  ∃ c, c ∈ W.consents ∧ Signed W p c ∧ BoundTo c req ∧ Touches W c

abbrev DisavowedReached (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (q : Nat × Bool) (t : Int) : Prop :=
  ∃ c, c ∈ W.consents ∧ CoreValid W rd req n q.1 q.2 c t ∧ Disavowed W q.1 c t

inductive CReason
  | needsUnknown | inalienable | stale | missing | disavowed
  deriving DecidableEq, Repr

inductive COut
  | allow
  | deny (r : CReason)
  | defer (r : CReason)
  deriving DecidableEq, Repr

/-- The gate once the requirements are known. -/
def decideN (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (t : Int) : COut :=
    if n.rclass = .inalienable then .deny .inalienable
    else if ∃ q, q ∈ needed n ∧ InalSigned W req q.1 then .deny .inalienable
    else if W.current = false then .defer .stale
    else if ∀ q, q ∈ needed n → PersonOK W rd req n q t then .allow
    else if ∃ q, q ∈ needed n ∧ ¬ PersonOK W rd req n q t ∧ DisavowedReached W rd req n q t
      then .defer .disavowed
    else .defer .missing

/-- The consent gate (Rust `dos_consent::decide`): unknown requirements are DEFER. -/
def decideC (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : Option NeedsV2) (t : Int) : COut :=
  match n with
  | none => .defer .needsUnknown
  | some n => decideN W rd req n t

theorem decideC_some (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (t : Int) : decideC W rd req (some n) t = decideN W rd req n t := rfl

theorem decideC_allow_iff (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) :
    decideC W rd req (some n) t = .allow ↔
      n.rclass = .waivable ∧ W.current = true ∧
        (∀ q, q ∈ needed n → ¬ InalSigned W req q.1) ∧
        ∀ q, q ∈ needed n → PersonOK W rd req n q t := by
  rw [decideC_some]
  unfold decideN
  constructor
  · intro h
    by_cases h1 : n.rclass = .inalienable
    · rw [ite_eq_left h1] at h; cases h
    rw [ite_eq_right h1] at h
    by_cases h3 : ∃ q, q ∈ needed n ∧ InalSigned W req q.1
    · rw [ite_eq_left h3] at h; cases h
    rw [ite_eq_right h3] at h
    by_cases h2 : W.current = false
    · rw [ite_eq_left h2] at h; cases h
    rw [ite_eq_right h2] at h
    by_cases h4 : ∀ q, q ∈ needed n → PersonOK W rd req n q t
    · refine ⟨?_, ?_, fun q hq hi => h3 ⟨q, hq, hi⟩, h4⟩
      · cases hr : n.rclass
        · rfl
        · exact absurd hr h1
      · cases hc : W.current
        · exact absurd hc h2
        · rfl
    · rw [ite_eq_right h4] at h
      split at h <;> cases h
  · intro ⟨h1, h2, h3, h4⟩
    have e1 : ¬ n.rclass = .inalienable := by rw [h1]; decide
    have e2 : ¬ W.current = false := by rw [h2]; decide
    have e3 : ¬ ∃ q, q ∈ needed n ∧ InalSigned W req q.1 := fun ⟨q, hq, hi⟩ => h3 q hq hi
    rw [ite_eq_right e1, ite_eq_right e3, ite_eq_right e2, ite_eq_left h4]

theorem cv2_needs_unknown_defers (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (t : Int) : decideC W rd req none t = .defer .needsUnknown := rfl

theorem cv2_stale_defers (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (h1 : n.rclass = .waivable)
    (hi : ∀ q, q ∈ needed n → ¬ InalSigned W req q.1) (h : W.current = false) :
    decideC W rd req (some n) t = .defer .stale := by
  have e1 : ¬ n.rclass = .inalienable := by rw [h1]; decide
  have e3 : ¬ ∃ q, q ∈ needed n ∧ InalSigned W req q.1 := fun ⟨q, hq, h'⟩ => hi q hq h'
  rw [decideC_some]
  unfold decideN
  rw [ite_eq_right e1, ite_eq_right e3, ite_eq_left h]

/-- An action touching an inalienable right is DENY, whatever consents exist. -/
theorem cv2_inalienable_action_denied (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (h : n.rclass = .inalienable) :
    decideC W rd req (some n) t = .deny .inalienable := by
  rw [decideC_some]
  unfold decideN
  rw [ite_eq_left h]

/-- A consent that touches an inalienable right (tagged so, not terminable at will, or whose
    manifest waives such a right), signed by a needed person, makes the action DENY, even when
    every needed person also holds a valid consent, and even when a source is stale (a
    corrupt record elsewhere cannot hide a verified waiver behind a DEFER). -/
theorem cv2_inalienable_record_denied (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (h1 : n.rclass = .waivable)
    (q : Nat × Bool) (hq : q ∈ needed n) (hi : InalSigned W req q.1) :
    decideC W rd req (some n) t = .deny .inalienable := by
  have e1 : ¬ n.rclass = .inalienable := by rw [h1]; decide
  rw [decideC_some]
  unfold decideN
  rw [ite_eq_right e1, ite_eq_left ⟨q, hq, hi⟩]

theorem cv2_allow_person (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (t : Int) (h : decideC W rd req (some n) t = .allow) (q : Nat × Bool)
    (hq : q ∈ needed n) : ∃ c, c ∈ W.consents ∧ ValidV2 W rd req n q.1 q.2 c t :=
  ((decideC_allow_iff W rd req n t).1 h).2.2.2 q hq

/-- Silence is not consent: a needed person with no record blocks ALLOW. -/
theorem cv2_silence_not_consent (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool) (hq : q ∈ needed n)
    (hnone : ∀ c, c ∈ W.consents → c.person ≠ q.1) :
    decideC W rd req (some n) t ≠ .allow := by
  intro h
  obtain ⟨c, hc, ⟨⟨⟨hp, -⟩, -⟩, -⟩⟩ := cv2_allow_person W rd req n t h q hq
  exact hnone c hc hp

/-- A model, machine or agent is never a consenting principal: if the registry does not list a
    needed person as a human, nothing is allowed. -/
theorem cv2_model_never_principal (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool) (hq : q ∈ needed n)
    (hk : ∀ e, e ∈ W.principals → e.id = q.1 → e.kind ≠ .human) :
    decideC W rd req (some n) t ≠ .allow := by
  intro h
  obtain ⟨-, -, ⟨⟨⟨-, e, he, hid, hkind, -⟩, -⟩, -⟩⟩ := cv2_allow_person W rd req n t h q hq
  exact hk e he hid hkind

/-- Every needed person is a registered human, never the acting agent. -/
theorem cv2_allow_human_principals (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (h : decideC W rd req (some n) t = .allow) :
    ∀ q, q ∈ needed n → q.1 ≠ req.actor ∧ ∃ e, e ∈ W.principals ∧ e.id = q.1 ∧ e.kind = .human :=
  by
  intro q hq
  obtain ⟨-, -, ⟨⟨⟨-, e, he, hid, hkind, -⟩, hact, -⟩, -⟩⟩ := cv2_allow_person W rd req n t h q hq
  exact ⟨hact, e, he, hid, hkind⟩

/-- WYSIWYS: every consent relied on carries the digest of the kernel's own rendering of this
    request, its terms and the manifest it names. -/
theorem cv2_wysiwys (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (t : Int) (h : decideC W rd req (some n) t = .allow) :
    ∀ q, q ∈ needed n → ∃ c m, c ∈ W.consents ∧ c.person = q.1 ∧ m ∈ W.manifests ∧
      m.id = c.manifest ∧ rd req c.terms m = some c.rendering := by
  intro q hq
  obtain ⟨c, hc, ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩⟩ := cv2_allow_person W rd req n t h q hq
  exact ⟨c, m, hc, hsig.1, hm, hmid, hrd⟩

/-- Nothing illegible is consented to: if the rendering is refused (over the bound), no action
    that needs anyone's consent is allowed. -/
theorem cv2_illegible_never_allows (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (hill : ∀ x m, rd req x m = none)
    (hne : needed n ≠ []) : decideC W rd req (some n) t ≠ .allow := by
  intro h
  cases hn : needed n with
  | nil => exact hne hn
  | cons q _ =>
    have hq : q ∈ needed n := by simp [hn]
    obtain ⟨c, m, -, -, -, -, hr⟩ := cv2_wysiwys W rd req n t h q hq
    rw [hill] at hr
    cases hr

/-- TD8.3: a consent relied on is bound to this request's fingerprint (per-act) or scope. -/
theorem cv2_bound_to_request (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int)
    (h : ValidV2 W rd req n p b c t) :
    (c.mode = .act ∧ c.subject = req.fp) ∨ (c.mode = .standing ∧ c.subject = req.scope) := by
  obtain ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
  exact hbd

/-- A consent valid for one request is not valid for a request with another fingerprint and
    another scope (with `reqFp_inj`, for another call). -/
theorem cv2_not_transferable (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req req' : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t t' : Int)
    (hfp : req.fp ≠ req'.fp) (hsc : req.scope ≠ req'.scope)
    (h : ValidV2 W rd req n p b c t) : ¬ ValidV2 W rd req' n p b c t' := by
  intro h'
  rcases cv2_bound_to_request W rd req n p b c t h with ⟨hm, hs⟩ | ⟨hm, hs⟩ <;>
    rcases cv2_bound_to_request W rd req' n p b c t' h' with ⟨hm', hs'⟩ | ⟨hm', hs'⟩
  · exact hfp (hs.symm.trans hs')
  · rw [hm] at hm'; cases hm'
  · rw [hm] at hm'; cases hm'
  · exact hsc (hs.symm.trans hs')

/-- Omission voids: a consent whose manifest lacks a required disclosure is not valid. -/
theorem cv2_omission_voids (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int) (x : Nat)
    (hx : x ∈ n.required)
    (hom : ∀ m, m ∈ W.manifests → m.id = c.manifest → x ∉ m.disclosed) :
    ¬ ValidV2 W rd req n p b c t := by
  intro h
  obtain ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
  exact hom m hm hmid (hreq x hx)

/-- A manifest the requester did not attest complete voids the consent. -/
theorem cv2_incomplete_voids (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int)
    (hinc : ∀ m, m ∈ W.manifests → m.id = c.manifest → m.complete = false) :
    ¬ ValidV2 W rd req n p b c t := by
  intro h
  obtain ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
  rw [hinc m hm hmid] at hcomp
  cases hcomp

/-- Fraud voids: an established k-of-n finding makes the consent invalid at every time. -/
theorem cv2_fraud_voids (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat) (req : CReq)
    (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int) (hf : FraudEst W c.id) :
    ¬ ValidV2 W rd req n p b c t := by
  intro h
  obtain ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
  exact hfr hf

/-- Revocation is future-only: one effective after `t` does not change validity at `t`. -/
theorem cv2_revocation_future_only (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int) (r : Revoc)
    (hlate : t < effective r) :
    ValidV2 { W with revocs := r :: W.revocs } rd req n p b c t ↔ ValidV2 W rd req n p b c t := by
  have hR : RevokedAt { W with revocs := r :: W.revocs } c.id t ↔ RevokedAt W c.id t := by
    constructor
    · rintro ⟨x, hx, hxc, hxt⟩
      rcases List.mem_cons.1 hx with rfl | hx
      · exact absurd hxt (Int.not_le.2 hlate)
      · exact ⟨x, hx, hxc, hxt⟩
    · rintro ⟨x, hx, hxc, hxt⟩
      exact ⟨x, List.mem_cons_of_mem _ hx, hxc, hxt⟩
  constructor
  · rintro ⟨⟨a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15⟩, a16⟩
    exact ⟨⟨a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, fun hr => a14 (hR.2 hr),
      a15⟩, a16⟩
  · rintro ⟨⟨a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15⟩, a16⟩
    exact ⟨⟨a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, fun hr => a14 (hR.1 hr),
      a15⟩, a16⟩

/-- A revocation of this consent effective at or before `t` voids it at `t`; a backdated
    revocation is effective only from its receipt. -/
theorem cv2_revocation_effective_voids (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int) (r : Revoc)
    (hr : r ∈ W.revocs) (hc : r.consent = c.id) (ht : effective r ≤ t) :
    ¬ ValidV2 W rd req n p b c t ∧ r.received ≤ effective r ∧ r.stated ≤ effective r :=
  ⟨fun h => by
    obtain ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
    exact hrev ⟨r, hr, hc, ht⟩, Int.le_max_right _ _, Int.le_max_left _ _⟩

/-- A world that only adds blocking facts (revocations, disavowals, fraud findings, uses) and
    keeps everything else. -/
structure Blocks (W W' : CWorld) : Prop where
  principals : W'.principals = W.principals
  idps : W'.idps = W.idps
  attestors : W'.attestors = W.attestors
  k : W'.k = W.k
  manifests : W'.manifests = W.manifests
  consents : W'.consents = W.consents
  capacities : W'.capacities = W.capacities
  current : W'.current = W.current
  revocs : ∀ r, r ∈ W.revocs → r ∈ W'.revocs
  disavs : ∀ d, d ∈ W.disavs → d ∈ W'.disavs
  frauds : ∀ f, f ∈ W.frauds → f ∈ W'.frauds
  uses : ∀ id, usesOf W id ≤ usesOf W' id

theorem validV2_antitone {W W' : CWorld} (hb : Blocks W W')
    (rd : CReq → Terms → Manifest → Option Nat) (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool)
    (c : ConsentV2) (t : Int) (h : ValidV2 W' rd req n p b c t) : ValidV2 W rd req n p b c t := by
  obtain ⟨⟨⟨hp, e, he, hrest⟩, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms,
    ⟨e2, he2, hrest2⟩, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
  have caps : ∀ x, CapAt W' p x → CapAt W p x := by
    intro x ⟨y, hy, hiss, hr⟩
    exact ⟨y, hb.capacities ▸ hy, hb.idps ▸ hiss, hr⟩
  refine ⟨⟨⟨hp, e, hb.principals ▸ he, hrest⟩, hact, hbd, ?_, hper, hterm, hi, hs, hu,
    ⟨m, hb.manifests ▸ hm, hmid, hms, ⟨e2, hb.principals ▸ he2, hrest2⟩, hcomp, hreq, hirr, hrd⟩,
    caps _ hcap1, caps _ hcap2, ?_, ?_, ?_⟩, ?_⟩
  · rintro (h1 | h1 | ⟨m', hm', h2, h2', h3⟩)
    · exact htouch (Or.inl h1)
    · exact htouch (Or.inr (Or.inl h1))
    · exact htouch (Or.inr (Or.inr ⟨m', hb.manifests ▸ hm', h2, h2', h3⟩))
  · rintro ⟨f, hf, hfc, hk⟩
    exact hfr ⟨f, hb.frauds f hf, hfc, by rw [hb.k, hb.attestors]; exact hk⟩
  · rintro ⟨r, hr, hrc, hrt⟩
    exact hrev ⟨r, hb.revocs r hr, hrc, hrt⟩
  · exact Nat.lt_of_le_of_lt (hb.uses c.id) huse
  · rintro ⟨d, hd, hdr⟩
    exact hdis ⟨d, hb.disavs d hd, hdr⟩

/-- Adding revocations, disavowals, fraud findings or uses never turns a refusal into ALLOW. -/
theorem cv2_blocks_never_grant {W W' : CWorld} (hb : Blocks W W')
    (rd : CReq → Terms → Manifest → Option Nat) (req : CReq) (n : NeedsV2) (t : Int)
    (h : decideC W' rd req (some n) t = .allow) : decideC W rd req (some n) t = .allow := by
  obtain ⟨h1, h2, h3, h4⟩ := (decideC_allow_iff W' rd req n t).1 h
  refine (decideC_allow_iff W rd req n t).2 ⟨h1, hb.current ▸ h2, ?_, ?_⟩
  · intro q hq ⟨c, hc, hs, hbd, ht⟩
    refine h3 q hq ⟨c, hb.consents ▸ hc, ?_, hbd, ?_⟩
    · obtain ⟨hp, e, he, hr⟩ := hs
      exact ⟨hp, e, hb.principals ▸ he, hr⟩
    · rcases ht with h | h | ⟨m, hm, h2, h2', h3⟩
      · exact Or.inl h
      · exact Or.inr (Or.inl h)
      · exact Or.inr (Or.inr ⟨m, hb.manifests ▸ hm, h2, h2', h3⟩)
  · intro q hq
    obtain ⟨c, hc, hv⟩ := h4 q hq
    exact ⟨c, hb.consents ▸ hc, validV2_antitone hb rd req n q.1 q.2 c t hv⟩

theorem cv2_fraud_never_grants (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (f : Fraud)
    (h : decideC { W with frauds := f :: W.frauds } rd req (some n) t = .allow) :
    decideC W rd req (some n) t = .allow :=
  cv2_blocks_never_grant (W := W) (W' := { W with frauds := f :: W.frauds }) ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ h => h, fun _ h => h,
    fun _ h => List.mem_cons_of_mem _ h, fun _ => Nat.le_refl _⟩ rd req n t h

theorem cv2_revocation_never_grants (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (r : Revoc)
    (h : decideC { W with revocs := r :: W.revocs } rd req (some n) t = .allow) :
    decideC W rd req (some n) t = .allow :=
  cv2_blocks_never_grant (W := W) (W' := { W with revocs := r :: W.revocs }) ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
    fun _ h => List.mem_cons_of_mem _ h, fun _ h => h, fun _ h => h, fun _ => Nat.le_refl _⟩
    rd req n t h

theorem cv2_disavowal_never_grants (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (d : Disav)
    (h : decideC { W with disavs := d :: W.disavs } rd req (some n) t = .allow) :
    decideC W rd req (some n) t = .allow :=
  cv2_blocks_never_grant (W := W) (W' := { W with disavs := d :: W.disavs }) ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ h => h,
    fun _ h => List.mem_cons_of_mem _ h, fun _ h => h, fun _ => Nat.le_refl _⟩ rd req n t h

/-- The duress channel: once a disavowal of every consent of a needed person is received (at
    or before `t`), and every consent of theirs was issued before it, nothing is allowed. -/
theorem cv2_disavowal_defers (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool) (hq : q ∈ needed n) (d : Disav)
    (hd : d ∈ W.disavs) (hp : d.person = q.1) (hall : d.all = true) (ht : d.received ≤ t)
    (hiss : ∀ c, c ∈ W.consents → c.person = q.1 → c.issued ≤ d.received) :
    decideC W rd req (some n) t ≠ .allow := by
  intro h
  obtain ⟨c, hc, ⟨⟨⟨hcp, -⟩, -⟩, hnd⟩⟩ := cv2_allow_person W rd req n t h q hq
  exact hnd ⟨d, hd, hp, ht, Or.inl ⟨hall, hiss c hc hcp⟩⟩

/-- Capacity at consent time and at decision time. -/
theorem cv2_capacity_required (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int)
    (h : ValidV2 W rd req n p b c t) : CapAt W p c.issued ∧ CapAt W p t := by
  obtain ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩ := h
  exact ⟨hcap1, hcap2⟩

/-- A standing consent is term-bound: finite, at most 90 days, at most 1000 uses, a use left,
    terminable at will, never relied on where per-act consent is required. -/
theorem cv2_standing_bounded (W : CWorld) (rd : CReq → Terms → Manifest → Option Nat)
    (req : CReq) (n : NeedsV2) (p : Nat) (b : Bool) (c : ConsentV2) (t : Int)
    (h : ValidV2 W rd req n p b c t) (hs : c.mode = .standing) :
    t < c.upto ∧ c.upto - c.since ≤ maxStandingTerm ∧ c.maxUses ≤ maxStandingUses ∧
      usesOf W c.id < c.maxUses ∧ c.atWill = true ∧ b = false := by
  obtain ⟨⟨_, _, _, htouch, hper, ⟨_, _, _, hst⟩, _, _, hu, _, _, _, _, _, huse⟩, _⟩ := h
  refine ⟨hu, (hst hs).1, (hst hs).2.2, huse, ?_, ?_⟩
  · cases h : c.atWill
    · exact absurd (Or.inr (Or.inl h)) htouch
    · rfl
  · cases b
    · rfl
    · rw [hper rfl] at hs; cases hs

/-- An irreversible action needs the principal's own per-act consent. -/
theorem cv2_irreversible_needs_principal_act (W : CWorld)
    (rd : CReq → Terms → Manifest → Option Nat) (req : CReq) (n : NeedsV2) (t : Int)
    (hi : n.irreversible = true) (h : decideC W rd req (some n) t = .allow) :
    ∃ c, c ∈ W.consents ∧ c.person = n.principal ∧ c.mode = .act ∧ c.subject = req.fp := by
  have hq : (n.principal, true) ∈ needed n := by
    simp [needed, hi]
  obtain ⟨c, hc, ⟨⟨hsig, hact, hbd, htouch, hper, hterm, hi, hs, hu, ⟨m, hm, hmid, hms, hreqk, hcomp, hreq, hirr, hrd⟩, hcap1, hcap2, hfr, hrev, huse⟩, hdis⟩⟩ := cv2_allow_person W rd req n t h _ hq
  have hmode : c.mode = .act := hper rfl
  refine ⟨c, hc, hsig.1, hmode, ?_⟩
  rcases hbd with ⟨_, hs⟩ | ⟨hm', _⟩
  · exact hs
  · rw [hmode] at hm'; cases hm'

/-! ### Witnesses and vectors -/

/-- A rendering function for the vectors: legible unless the manifest discloses kind 99. -/
def rdW (req : CReq) (x : Terms) (m : Manifest) : Option Nat :=
  if 99 ∈ m.disclosed then none else some (req.fp + 7 * x.manifest + m.id)

def reqW : CReq := ⟨9, 500, 600⟩
def needsW : NeedsV2 := ⟨1, [2], false, .waivable, [3]⟩
def manW : Manifest := ⟨40, 1, 500, [3], false, true, 11⟩
def conW : ConsentV2 :=
  ⟨70, 2, 12, .act, 500, 820, 40, .waivable, 0, 100, 1, true, 0⟩
def worldW : CWorld :=
  { principals := [⟨1, .human, 11, 111⟩, ⟨2, .human, 12, 112⟩, ⟨9, .agent, 19, 0⟩],
    idps := [5], attestors := [61, 62, 63], k := 2, manifests := [manW], consents := [conW],
    capacities := [⟨2, 5, true, true, false, -10, 1000⟩], current := true }

/-- Consistency by model existence: a world in which an action needing a consent is allowed. -/
theorem cv2_consistent : decideC worldW rdW reqW (some needsW) 50 = .allow := by decide

theorem v_cv2_control_fraud_below_k :
    decideC { worldW with frauds := [⟨70, [61, 61, 99]⟩] } rdW reqW (some needsW) 50 = .allow ∧
      decideC { worldW with frauds := [⟨70, [61, 62]⟩] } rdW reqW (some needsW) 50 =
        .defer .missing := by decide

theorem v_cv2_revocation_future_only :
    decideC { worldW with revocs := [⟨70, 10, 60⟩] } rdW reqW (some needsW) 50 = .allow ∧
      decideC { worldW with revocs := [⟨70, 10, 60⟩] } rdW reqW (some needsW) 60 =
        .defer .missing := by decide

/-- A consent issued after a disavowal-of-all was received. -/
def conLate : ConsentV2 := { conW with issued := 45, since := 45 }

theorem v_cv2_disavowal :
    decideC { worldW with disavs := [⟨2, true, 0, 40⟩] } rdW reqW (some needsW) 50 =
        .defer .disavowed ∧
      decideC { worldW with disavs := [⟨2, true, 0, 60⟩] } rdW reqW (some needsW) 50 = .allow ∧
      -- a disavowal of all covers only consents issued before it was received
      decideC { worldW with consents := [conLate], disavs := [⟨2, true, 0, 40⟩] } rdW reqW
        (some needsW) 50 = .allow ∧
      decideC { worldW with disavs := [⟨2, false, 70, 50⟩] } rdW reqW (some needsW) 50 =
        .defer .disavowed := by decide

theorem v_cv2_inalienable :
    decideC worldW rdW reqW (some { needsW with rclass := .inalienable }) 50 =
        .deny .inalienable ∧
      decideC { worldW with consents := [{ conW with atWill := false }, conW] } rdW reqW
        (some needsW) 50 = .deny .inalienable ∧
      decideC { worldW with consents := [conW, { conW with rclass := .inalienable }] } rdW reqW
        (some needsW) 50 = .deny .inalienable ∧
      -- a stale source does not hide a verified waiver
      decideC { worldW with current := false, consents := [{ conW with atWill := false }] }
        rdW reqW (some needsW) 50 = .deny .inalienable ∧
      -- an unsigned waiver does not deny (no DoS by injecting records)
      decideC { worldW with consents := [{ conW with signer := 13, rclass := .inalienable }, conW] }
        rdW reqW (some needsW) 50 = .allow := by decide

/-- Design order after E-B7 (owner decision 2026-12-17): a verified waiver is DENY even when a
    source is stale (rows 4 and 5 of `design/consent.md`); the Rust gate reads every record
    first, so this holds whichever person or record it reads first. Was
    `v_cv2_stale_before_waiver` (both cases DEFER stale before E-B7). -/
theorem v_cv2_waiver_before_stale :
    decideC { worldW with current := false, consents := [{ conW with atWill := false }] }
        rdW reqW (some needsW) 50 = .deny .inalienable ∧
      decideC { worldW with current := false, consents := [conW, { conW with rclass := .inalienable }] }
        rdW reqW (some needsW) 50 = .deny .inalienable := by decide

theorem v_cv2_principal :
    decideC { worldW with principals := [⟨1, .human, 11, 111⟩, ⟨2, .model, 12, 112⟩] } rdW reqW
        (some needsW) 50 = .defer .missing ∧
      decideC worldW rdW { reqW with actor := 2 } (some needsW) 50 = .defer .missing ∧
      decideC { worldW with consents := [{ conW with signer := 112 }] } rdW reqW (some needsW) 50 =
        .defer .missing := by decide

theorem v_cv2_wysiwys :
    decideC { worldW with consents := [{ conW with rendering := 1 }] } rdW reqW (some needsW) 50 =
        .defer .missing ∧
      decideC worldW rdW { reqW with fp := 501 } (some needsW) 50 = .defer .missing := by decide

theorem v_cv2_disclosure :
    decideC worldW rdW reqW (some { needsW with required := [3, 4] }) 50 = .defer .missing ∧
      decideC { worldW with manifests := [{ manW with complete := false }] } rdW reqW
        (some needsW) 50 = .defer .missing ∧
      decideC { worldW with manifests := [{ manW with signer := 12 }] } rdW reqW
        (some needsW) 50 = .defer .missing := by decide

theorem v_cv2_capacity_term_uses :
    decideC { worldW with capacities := [⟨2, 5, true, true, false, 1, 1000⟩] } rdW reqW
        (some needsW) 50 = .defer .missing ∧
      decideC { worldW with capacities := [⟨2, 6, true, true, false, -10, 1000⟩] } rdW reqW
        (some needsW) 50 = .defer .missing ∧
      decideC worldW rdW reqW (some needsW) 100 = .defer .missing ∧
      decideC { worldW with uses := [(70, 1)] } rdW reqW (some needsW) 50 = .defer .missing := by
  decide

theorem v_cv2_stale_unknown_irreversible :
    decideC { worldW with current := false } rdW reqW (some needsW) 50 = .defer .stale ∧
      decideC worldW rdW reqW none 50 = .defer .needsUnknown ∧
      decideC worldW rdW reqW (some { needsW with irreversible := true }) 50 = .defer .missing := by
  decide

/-! Hypotheses of the main theorems are satisfiable. -/

-- `cv2_revocation_future_only`, `cv2_revocation_effective_voids`
example : (50 : Int) < effective ⟨70, 10, 60⟩ ∧ effective ⟨70, 10, 60⟩ ≤ (60 : Int) := by decide

-- `cv2_disavowal_defers`
example : (⟨2, true, 0, 40⟩ : Disav).received ≤ (50 : Int) ∧ conW.issued ≤ (40 : Int) := by decide

-- `cv2_illegible_never_allows`, `cv2_omission_voids`
example : rdW reqW conW.terms { manW with disclosed := [3, 99] } = none ∧ needed needsW ≠ [] ∧
    (4 : Nat) ∉ manW.disclosed := by decide

-- `cv2_not_transferable`
example : reqW.fp ≠ (⟨9, 501, 601⟩ : CReq).fp ∧ reqW.scope ≠ (⟨9, 501, 601⟩ : CReq).scope := by
  decide

end CoreV2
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

/-!
# The cell obeys Formal Core v2

Generated by `formal/cell/assemble.sh` from `formal/core-v2/CoreV2.lean`, `formal/cell/Cell.lean`
and `Principles.lean.in`. Do not edit the generated file.

`Cell` does not bring an ethics of its own. `toDB` writes the cell's situation down as a fact base
of `CoreV2`; whenever the cell deletes, that core finds the ownership clear, every consent given
(for an irreversible act, the principal's own too), and no layer 0 or 1 rule against it.
The grant clause (`Authorized`) is not used: in the cell the holders act themselves, there is no
delegation to check.
-/
namespace Principles
open Cell

/-- The number of the one operation. -/
def opDelete : Nat := 1

/-- Titles: one per holder. Consents: one per person who signed this approval, valid until it
expires, bound to the thing and number shown. `nobody` things are a layer 0 deny. -/
def toDB (holders : Nat → List Nat) (things signers : List Nat) (now : Nat) (a : Approval) :
    CoreV2.DB :=
  { persons := things.flatMap holders
    titles := things.flatMap (fun i => (holders i).map (fun p => (i, p)))
    consents := signers.map (fun p => ⟨p, a.id, a.seq, now, a.exp⟩)
    denies := (things.filter (fun i => (holders i).isEmpty)).map (fun i => ⟨0, some i, opDelete⟩) }

/-- The deletion as a core action: irreversible, touching the thing and nothing else. -/
def act (actor principal now : Nat) (a : Approval) : CoreV2.Action :=
  { id := a.id, actor, principal, res := a.id, op := opDelete, purpose := 0, amount := 0
    time := now, effects := some [], src := .owner, irreversible := true, rendering := a.seq
    chain := [] }

variable {Sig : Type} (ok : Nat → Approval → Sig → Bool) (holders : Nat → List Nat)

/-- **Whenever the cell allows, the core's ownership, consent and hard-rule clauses hold**, for
every holder taken as the principal. -/
theorem cell_respects_core {things signers : List Nat} {a : Approval} {used now ttl : Nat}
    {sigs : List Sig} {present : Bool} (hthing : a.id ∈ things)
    (euf : ∀ p s, ok p a s = true → p ∈ signers)
    (h : allowed a used now ttl (consented ok a (holders a.id) sigs) present = true)
    (actor principal : Nat) (hp : principal ∈ holders a.id) :
    let db := toDB holders things signers now a
    let x := act actor principal now a
    CoreV2.OwnershipClear db x ∧ CoreV2.ConsentsOK db x ∧ ¬ CoreV2.HardDenied db x := by
  obtain ⟨-, hexp, -, hc, -⟩ := allowed_iff.1 h
  have hag := consented_agreed ok holders (Signed := fun p b => b = a → p ∈ signers)
    (fun p b s hs e => euf p s (e ▸ hs)) hc
  have valid : ∀ p ∈ holders a.id,
      CoreV2.ValidConsent (toDB holders things signers now a) p (act actor principal now a) := by
    intro p hp
    refine ⟨⟨⟨p, a.id, a.seq, now, a.exp⟩, ?_, rfl, rfl, rfl, Int.le_refl _, ?_⟩, ?_⟩
    · exact List.mem_map.2 ⟨p, hag.2 p hp rfl, rfl⟩
    · exact Int.ofNat_lt.2 hexp
    · rintro ⟨x, hx, -⟩; exact absurd hx List.not_mem_nil
  refine ⟨⟨rfl, ?_⟩, ⟨?_, fun _ => valid principal hp⟩, ?_⟩
  · intro r hr
    have hr : r = a.id := by simpa [CoreV2.Res, act] using hr
    subst hr
    exact ⟨(a.id, principal), List.mem_flatMap.2 ⟨a.id, hthing, List.mem_map.2 ⟨_, hp, rfl⟩⟩, rfl⟩
  · intro t ht hr
    have hr : t.1 = a.id := by simpa [CoreV2.Res, act] using hr
    obtain ⟨i, -, hi⟩ := List.mem_flatMap.1 ht
    obtain ⟨q, hq, rfl⟩ := List.mem_map.1 hi
    exact .inr (valid q (hr ▸ hq))
  · rintro ⟨d, hd, -, hm, -⟩
    obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hd
    have he := (List.mem_filter.1 hi).2
    rcases hm with hm | hm
    · cases hm
    · have : i = a.id := Option.some.inj hm
      subst this
      exact hag.1 (List.isEmpty_iff.1 he)

end Principles
