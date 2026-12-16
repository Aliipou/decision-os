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

/-! # Part 3: the ownership registry (workstream F, `design/registry.md`, decision E36)

Model of `crates/dos-registry`: title is the fold of evidence events; nothing else sets it.
Persons are `Nat` keys. `registered` never changes in the model (registration needs the
person's own key and an attestor quorum and gives no title); `living` only shrinks (death,
by an attestor quorum, removes a person from it). Every title-changing event needs the
signature of a LIVING person who is a party of that title (claimant, current holders and
recipients, challenger, an arbiter appointed by every party). The operator, the kernel and
the attestors are keys that are not living persons.

Proved:
  * `reg_operator_never_changes_title`, `reg_operator_trace_never_changes_title`: an event
    (or any trace of events) none of whose signers is a living person leaves every title
    exactly as it was; `reg_decree_is_noop`: a decree is not evidence;
  * `reg_artifact_to_principal`, `reg_holders_registered` (invariant), `reg_agent_never_holds`,
    `reg_agent_never_holds_trace`: an artifact vests in the verified chain root; every holder
    and every claimant is a registered person, so an agent (not a person) never holds;
  * `reg_first_registration_not_acquisition`: a registration on a held object makes it
    disputed, it never replaces the holder;
  * lookup: `reg_lookup_disputed_defer`, `reg_lookup_unowned_defer` (no default owner),
    `reg_lookup_commons_exclusive_deny`, `reg_lookup_dead_deny`, `reg_lookup_allow_sound`;
  * bridge to the decision function of part 1 (`evaluate`): `reg_not_held_no_allow`,
    `reg_disputed_no_allow`, `reg_commons_no_allow`, `reg_unowned_no_allow`: with the titles
    the registry exports, an action touching a disputed, commons or unowned object is never
    ALLOWed (so no grant over commons is ever exercised);
  * `reg_witness_*`: every lookup outcome and the main transitions are reachable.
-/

namespace CoreV2

inductive RKind
  | acquire | artifact | transfer | challenge | withdraw | appoint | adjudicate | dedicate
  | death | decree
  deriving DecidableEq, Repr

inductive TState
  | none
  | held (hs : List Nat)
  | disputed (prior : List Nat) (claims : List Nat)
  | commons
  deriving DecidableEq, Repr

structure RReg where
  registered : List Nat
  living : List Nat
  title : Nat → TState
  appointed : Nat → Nat → Option Nat

/-- One evidence record. `chainRoot` is the root of the verified capability chain of an
    artifact (the chain is signed by it, so it must also be among the signers). -/
structure Ev where
  kind : RKind
  obj : Nat
  party : Nat
  to : List Nat
  arbiter : Nat
  signers : List Nat
  chainRoot : Option Nat
  quorum : Bool

def setTitle (r : RReg) (o : Nat) (t : TState) : RReg :=
  { r with title := fun x => if x = o then t else r.title x }

/-- A claim never overwrites: on a held object it opens a dispute. -/
def claim (r : RReg) (o p : Nat) : RReg :=
  match r.title o with
  | TState.none => setTitle r o (TState.held [p])
  | TState.held hs => setTitle r o (TState.disputed hs [p])
  | TState.disputed pr c => setTitle r o (TState.disputed pr (p :: c))
  | TState.commons => r

abbrev SignedLiving (r : RReg) (e : Ev) (x : Nat) : Prop := x ∈ r.living ∧ x ∈ e.signers

def step (r : RReg) (e : Ev) : RReg :=
  match e.kind with
  | .acquire => if SignedLiving r e e.party then claim r e.obj e.party else r
  | .artifact =>
    match e.chainRoot with
    | some p => if SignedLiving r e p then claim r e.obj p else r
    | Option.none => r
  | .challenge =>
    if SignedLiving r e e.party then
      match r.title e.obj with
      | TState.held _ => claim r e.obj e.party
      | TState.disputed _ _ => claim r e.obj e.party
      | _ => r
    else r
  | .transfer =>
    match r.title e.obj with
    | TState.held hs =>
      if hs ≠ [] ∧ (∀ h, h ∈ hs → SignedLiving r e h) ∧ e.to ≠ [] ∧
          (∀ t, t ∈ e.to → SignedLiving r e t) then setTitle r e.obj (TState.held e.to) else r
    | _ => r
  | .withdraw =>
    match r.title e.obj with
    | TState.disputed pr c =>
      if e.party ∈ c ∧ SignedLiving r e e.party then
        setTitle r e.obj
          (if c.erase e.party = [] then TState.held pr else TState.disputed pr (c.erase e.party))
      else r
    | _ => r
  | .appoint =>
    if SignedLiving r e e.party ∧ e.arbiter ∈ r.living then
      { r with appointed := fun o x =>
          if o = e.obj ∧ x = e.party then some e.arbiter else r.appointed o x }
    else r
  | .adjudicate =>
    match r.title e.obj with
    | TState.disputed pr c =>
      if SignedLiving r e e.arbiter ∧ (∀ x, x ∈ pr ++ c → r.appointed e.obj x = some e.arbiter) ∧
          e.to ≠ [] ∧ (∀ t, t ∈ e.to → t ∈ pr ++ c) then
        setTitle r e.obj (TState.held e.to)
      else r
    | _ => r
  | .dedicate =>
    match r.title e.obj with
    | TState.held hs =>
      if hs ≠ [] ∧ (∀ h, h ∈ hs → SignedLiving r e h) then setTitle r e.obj TState.commons else r
    | _ => r
  | .death => if e.quorum = true then { r with living := r.living.erase e.party } else r
  | .decree => r

def run (r : RReg) (es : List Ev) : RReg := es.foldl step r

/-! ### Frame lemmas -/

theorem claim_living (r : RReg) (o p : Nat) : (claim r o p).living = r.living := by
  unfold claim; split <;> rfl

theorem claim_registered (r : RReg) (o p : Nat) : (claim r o p).registered = r.registered := by
  unfold claim; split <;> rfl

theorem step_living (r : RReg) (e : Ev) :
    (step r e).living = r.living ∨ (step r e).living = r.living.erase e.party := by
  unfold step
  split <;> (repeat' split) <;> simp [claim_living, setTitle]

theorem step_living_sub (r : RReg) (e : Ev) (x : Nat) (h : x ∈ (step r e).living) :
    x ∈ r.living := by
  rcases step_living r e with h1 | h1
  · rw [h1] at h; exact h
  · rw [h1] at h; exact List.mem_of_mem_erase h

theorem step_registered (r : RReg) (e : Ev) : (step r e).registered = r.registered := by
  unfold step
  split <;> (repeat' split) <;> simp [claim_registered, setTitle]

/-! ### No operator action changes title -/

/-- No signer is a living person: the operator, a kernel key, attestors, nobody. -/
abbrev NoPersonSigns (r : RReg) (e : Ev) : Prop := ∀ s, s ∈ e.signers → s ∉ r.living

theorem reg_decree_is_noop (r : RReg) (e : Ev) (h : e.kind = .decree) : step r e = r := by
  simp [step, h]

theorem reg_operator_never_changes_title (r : RReg) (e : Ev) (hop : NoPersonSigns r e) :
    (step r e).title = r.title := by
  have nsl : ∀ x, ¬ SignedLiving r e x := fun x ⟨hl, hs⟩ => hop x hs hl
  unfold step
  split
  · simp [nsl]
  · split
    · simp [nsl]
    · rfl
  · simp [nsl]
  · split
    · rename_i hs _
      split
      · rename_i hc
        obtain ⟨_, _, hto, hall⟩ := hc
        cases hto' : e.to with
        | nil => exact absurd hto' hto
        | cons t _ =>
          exact absurd (hall t (by rw [hto']; exact List.mem_cons_self ..)) (nsl t)
      · rfl
    · rfl
  · split
    · split
      · rename_i hc; exact absurd hc.2 (nsl _)
      · rfl
    · rfl
  · split <;> rfl
  · split
    · split
      · rename_i hc; exact absurd hc.1 (nsl _)
      · rfl
    · rfl
  · split
    · rename_i hs _
      split
      · rename_i hc
        obtain ⟨hne, hall⟩ := hc
        cases hs' : hs with
        | nil => exact absurd hs' hne
        | cons h _ =>
          exact absurd (hall h (by rw [hs']; exact List.mem_cons_self ..)) (nsl h)
      · rfl
    · rfl
  · split <;> rfl
  · rfl

theorem reg_operator_trace_never_changes_title (es : List Ev) :
    ∀ (r : RReg), (∀ e, e ∈ es → ∀ s, s ∈ e.signers → s ∉ r.living) →
      (run r es).title = r.title := by
  induction es with
  | nil => intro r _; rfl
  | cons e es ih =>
    intro r hop
    have h1 : (step r e).title = r.title :=
      reg_operator_never_changes_title r e (hop e (List.mem_cons_self ..))
    have h2 : ∀ e', e' ∈ es → ∀ s, s ∈ e'.signers → s ∉ (step r e).living :=
      fun e' he s hs hl => hop e' (List.mem_cons_of_mem _ he) s hs (step_living_sub r e s hl)
    show (run (step r e) es).title = r.title
    rw [ih (step r e) h2, h1]

/-! ### Holders are registered persons; agents never hold; artifacts go to the principal -/

def Holds : TState → Nat → Prop
  | TState.held hs, x => x ∈ hs
  | TState.disputed pr c, x => x ∈ pr ∨ x ∈ c
  | _, _ => False

structure Wf (r : RReg) : Prop where
  living_reg : ∀ x, x ∈ r.living → x ∈ r.registered
  holds_reg : ∀ o x, Holds (r.title o) x → x ∈ r.registered

theorem setTitle_holds {r : RReg} {o' : Nat} {t : TState} (hw : Wf r)
    (ht : ∀ x, Holds t x → x ∈ r.registered) (o x : Nat)
    (h : Holds ((setTitle r o' t).title o) x) : x ∈ r.registered := by
  unfold setTitle at h
  simp only [] at h
  split at h
  · exact ht x h
  · exact hw.holds_reg o x h

theorem claim_holds {r : RReg} {o' p : Nat} (hw : Wf r) (hp : p ∈ r.registered) (o x : Nat)
    (h : Holds ((claim r o' p).title o) x) : x ∈ r.registered := by
  unfold claim at h
  split at h
  · refine setTitle_holds hw ?_ o x h
    intro y hy
    simp only [Holds, List.mem_singleton] at hy
    rw [hy]; exact hp
  · rename_i hs heq
    refine setTitle_holds hw ?_ o x h
    intro y hy
    simp only [Holds, List.mem_singleton] at hy
    rcases hy with hy | hy
    · exact hw.holds_reg o' y (by rw [heq]; exact hy)
    · rw [hy]; exact hp
  · rename_i pr c heq
    refine setTitle_holds hw ?_ o x h
    intro y hy
    simp only [Holds, List.mem_cons] at hy
    rcases hy with hy | hy | hy
    · exact hw.holds_reg o' y (by rw [heq]; exact Or.inl hy)
    · rw [hy]; exact hp
    · exact hw.holds_reg o' y (by rw [heq]; exact Or.inr hy)
  · exact hw.holds_reg o x h

theorem reg_holders_registered (r : RReg) (e : Ev) (hw : Wf r) : Wf (step r e) := by
  constructor
  · intro x hx
    rw [step_registered]
    exact hw.living_reg x (step_living_sub r e x hx)
  · intro o x h
    rw [step_registered]
    revert h
    unfold step
    split
    · split
      · rename_i hc; exact claim_holds hw (hw.living_reg _ hc.1) o x
      · exact hw.holds_reg o x
    · split
      · split
        · rename_i hc; exact claim_holds hw (hw.living_reg _ hc.1) o x
        · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · rename_i hc
        split
        · exact claim_holds hw (hw.living_reg _ hc.1) o x
        · exact claim_holds hw (hw.living_reg _ hc.1) o x
        · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · split
        · rename_i hc
          refine setTitle_holds hw ?_ o x
          intro y hy
          exact hw.living_reg y (hc.2.2.2 y hy).1
        · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · rename_i pr c heq
        split
        · refine setTitle_holds hw ?_ o x
          intro y hy
          split at hy
          · exact hw.holds_reg e.obj y (by rw [heq]; exact Or.inl hy)
          · rcases hy with hy | hy
            · exact hw.holds_reg e.obj y (by rw [heq]; exact Or.inl hy)
            · exact hw.holds_reg e.obj y (by rw [heq]; exact Or.inr (List.mem_of_mem_erase hy))
        · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · rename_i pr c heq
        split
        · rename_i hc
          refine setTitle_holds hw ?_ o x
          intro y hy
          have hy' := hc.2.2.2 y hy
          rcases List.mem_append.1 hy' with hy'' | hy''
          · exact hw.holds_reg e.obj y (by rw [heq]; exact Or.inl hy'')
          · exact hw.holds_reg e.obj y (by rw [heq]; exact Or.inr hy'')
        · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · split
        · refine setTitle_holds hw ?_ o x
          intro y hy
          exact absurd hy (by simp [Holds])
        · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · split
      · exact hw.holds_reg o x
      · exact hw.holds_reg o x
    · exact hw.holds_reg o x

theorem reg_agent_never_holds (r : RReg) (e : Ev) (agent o : Nat) (hw : Wf r)
    (ha : agent ∉ r.registered) : ¬ Holds ((step r e).title o) agent := fun h =>
  ha (by
    have := (reg_holders_registered r e hw).holds_reg o agent h
    rw [step_registered] at this
    exact this)

theorem run_wf (es : List Ev) : ∀ (r : RReg), Wf r → Wf (run r es) ∧
    (run r es).registered = r.registered := by
  induction es with
  | nil => intro r hw; exact ⟨hw, rfl⟩
  | cons e es ih =>
    intro r hw
    have := ih (step r e) (reg_holders_registered r e hw)
    exact ⟨this.1, this.2.trans (step_registered r e)⟩

theorem reg_agent_never_holds_trace (r : RReg) (es : List Ev) (agent o : Nat) (hw : Wf r)
    (ha : agent ∉ r.registered) : ¬ Holds ((run r es).title o) agent := fun h => by
  have ⟨hw', hreg⟩ := run_wf es r hw
  have := hw'.holds_reg o agent h
  rw [hreg] at this
  exact ha this

theorem reg_artifact_to_principal (r : RReg) (e : Ev) (p : Nat) (hk : e.kind = .artifact)
    (hc : e.chainRoot = some p) (hs : SignedLiving r e p) (hn : r.title e.obj = TState.none) :
    (step r e).title e.obj = TState.held [p] := by
  simp only [step, hk, hc]
  have hT : SignedLiving r e p = True := eq_true hs
  simp only [hT, ↓reduceIte]
  simp [claim, hn, setTitle]

theorem reg_first_registration_not_acquisition (r : RReg) (e : Ev) (hs : List Nat)
    (hk : e.kind = .acquire) (hh : r.title e.obj = TState.held hs) :
    (step r e).title e.obj = TState.disputed hs [e.party] ∨
      (step r e).title e.obj = TState.held hs := by
  by_cases h : SignedLiving r e e.party
  · left
    simp only [step, hk]
    have hT : SignedLiving r e e.party = True := eq_true h
    simp only [hT, ↓reduceIte]
    simp [claim, hh, setTitle]
  · right; simp [step, hk, h, hh]

/-! ### Lookup -/

inductive RV
  | allow | defer | deny
  deriving DecidableEq, Repr

/-- The registry's title verdict for principal `p` on object `o` (`excl`: an exclusive act;
    `mandate`: a live joint mandate from every co-owner for `p`). -/
def lookup (r : RReg) (o p : Nat) (excl mandate : Bool) : RV :=
  if p ∈ r.living then
    match r.title o with
    | TState.none => .defer
    | TState.commons => if excl = true then .deny else .allow
    | TState.disputed _ _ => .defer
    | TState.held hs =>
      if hs = [p] then .allow else if p ∈ hs ∧ mandate = true then .allow else .defer
  else .deny

theorem reg_lookup_disputed_defer (r : RReg) (o p : Nat) (excl m : Bool) (pr c : List Nat)
    (h : r.title o = TState.disputed pr c) : lookup r o p excl m ≠ .allow := by
  unfold lookup; rw [h]; split <;> simp

theorem reg_lookup_unowned_defer (r : RReg) (o p : Nat) (excl m : Bool)
    (h : r.title o = TState.none) : lookup r o p excl m ≠ .allow := by
  unfold lookup; rw [h]; split <;> simp

theorem reg_lookup_commons_exclusive_deny (r : RReg) (o p : Nat) (m : Bool)
    (h : r.title o = TState.commons) : lookup r o p true m = .deny := by
  unfold lookup; rw [h]; split <;> simp

theorem reg_lookup_dead_deny (r : RReg) (o p : Nat) (excl m : Bool) (h : p ∉ r.living) :
    lookup r o p excl m = .deny := by
  simp [lookup, h]

theorem reg_lookup_allow_sound (r : RReg) (o p : Nat) (excl m : Bool)
    (h : lookup r o p excl m = .allow) :
    p ∈ r.living ∧ ((∃ hs, r.title o = TState.held hs ∧ p ∈ hs) ∨
      (r.title o = TState.commons ∧ excl = false)) := by
  unfold lookup at h
  split at h
  · rename_i hl
    refine ⟨hl, ?_⟩
    split at h
    · cases h
    · rename_i heq
      split at h
      · cases h
      · exact Or.inr ⟨heq, by simpa using ‹¬excl = true›⟩
    · cases h
    · rename_i hs heq
      left
      refine ⟨hs, heq, ?_⟩
      split at h
      · rename_i h1; rw [h1]; exact List.mem_singleton_self p
      · split at h
        · rename_i h2; exact h2.1
        · cases h
  · cases h

/-! ### Bridge: registry titles drive the decision function of part 1 -/

def exportOne (r : RReg) (o : Nat) : List (Nat × Nat) :=
  match r.title o with
  | TState.held hs => hs.map (fun h => (o, h))
  | _ => []

/-- The titles the registry hands to `evaluate`: undisputed holdings only (a joint holding
    gives one title per co-owner, so `ConsentsOK` needs every co-owner). -/
def exportTitles (r : RReg) (objs : List Nat) : List (Nat × Nat) := objs.flatMap (exportOne r)

theorem mem_exportTitles {r : RReg} {objs : List Nat} {t : Nat × Nat}
    (h : t ∈ exportTitles r objs) : ∃ hs, r.title t.1 = TState.held hs ∧ t.2 ∈ hs := by
  unfold exportTitles at h
  obtain ⟨o, _, ho⟩ := List.mem_flatMap.1 h
  unfold exportOne at ho
  split at ho
  · rename_i hs heq
    obtain ⟨y, hy, rfl⟩ := List.mem_map.1 ho
    exact ⟨hs, heq, hy⟩
  · cases ho

theorem reg_not_held_no_allow (r : RReg) (objs : List Nat) (db : DB) (a : Action) (x : Nat)
    (hx : x ∈ Res a) (hn : ∀ hs, r.title x ≠ TState.held hs) :
    evaluate { db with titles := exportTitles r objs } a ≠ .allow := by
  intro h
  obtain ⟨_, _, ⟨_, hown⟩, _⟩ := (evaluate_allow_iff _ _).1 h
  obtain ⟨t, ht, htx⟩ := hown x hx
  obtain ⟨hs, heq, _⟩ := mem_exportTitles ht
  rw [htx] at heq
  exact hn hs heq

theorem reg_disputed_no_allow (r : RReg) (objs : List Nat) (db : DB) (a : Action) (x : Nat)
    (pr c : List Nat) (hx : x ∈ Res a) (hd : r.title x = TState.disputed pr c) :
    evaluate { db with titles := exportTitles r objs } a ≠ .allow :=
  reg_not_held_no_allow r objs db a x hx (fun hs h => by rw [hd] at h; cases h)

theorem reg_commons_no_allow (r : RReg) (objs : List Nat) (db : DB) (a : Action) (x : Nat)
    (hx : x ∈ Res a) (hc : r.title x = TState.commons) :
    evaluate { db with titles := exportTitles r objs } a ≠ .allow :=
  reg_not_held_no_allow r objs db a x hx (fun hs h => by rw [hc] at h; cases h)

theorem reg_unowned_no_allow (r : RReg) (objs : List Nat) (db : DB) (a : Action) (x : Nat)
    (hx : x ∈ Res a) (hc : r.title x = TState.none) :
    evaluate { db with titles := exportTitles r objs } a ≠ .allow :=
  reg_not_held_no_allow r objs db a x hx (fun hs h => by rw [hc] at h; cases h)

/-- No grant over a commons object is ever exercised: its resource is the action's own. -/
theorem reg_commons_never_granted (r : RReg) (objs : List Nat) (db : DB) (a : Action)
    (hc : r.title a.res = TState.commons) :
    evaluate { db with titles := exportTitles r objs } a ≠ .allow :=
  reg_commons_no_allow r objs db a a.res (List.mem_cons_self ..) hc

/-! ### Witnesses (non-vacuity) -/

def rTitle0 (o : Nat) : TState :=
  if o = 1 then TState.held [1] else if o = 2 then TState.disputed [1] [2]
  else if o = 3 then TState.commons else if o = 4 then TState.held [1, 2] else TState.none

def r0 : RReg := { registered := [1, 2, 3], living := [1, 2, 3], title := rTitle0,
                   appointed := fun _ _ => Option.none }

theorem reg_witness_lookup :
    lookup r0 1 1 true false = .allow ∧ lookup r0 1 2 true false = .defer ∧
    lookup r0 2 1 false false = .defer ∧ lookup r0 3 1 false false = .allow ∧
    lookup r0 3 1 true false = .deny ∧ lookup r0 9 1 false false = .defer ∧
    lookup r0 4 1 true false = .defer ∧ lookup r0 4 1 true true = .allow ∧
    lookup r0 1 7 false false = .deny := by decide

def evT0 : Ev :=
  { kind := RKind.transfer, obj := 1, party := 1, to := [3], arbiter := 0, signers := [1, 3],
    chainRoot := (Option.none : Option Nat), quorum := false }

theorem reg_witness_transfer : (step r0 evT0).title 1 = TState.held [3] := by
  simp [step, evT0, r0, rTitle0, setTitle, SignedLiving]

theorem reg_witness_operator_refused :
    (step r0 { evT0 with signers := [99] }).title 1 = TState.held [1] := by
  simp [step, evT0, r0, rTitle0, SignedLiving]

theorem reg_witness_artifact :
    (step r0 { evT0 with kind := .artifact, obj := 9, chainRoot := (some 2), signers := [2] }).title 9
      = TState.held [2] := by
  simp [step, r0, rTitle0, setTitle, SignedLiving, claim]

theorem reg_witness_dispute :
    (step r0 { evT0 with kind := .acquire, party := 2, signers := [2] }).title 1
      = TState.disputed [1] [2] := by
  simp [step, evT0, r0, rTitle0, setTitle, SignedLiving, claim]

theorem reg_witness_wf : Wf r0 := by
  constructor
  · intro x hx; exact hx
  · intro o x h
    simp only [r0, rTitle0] at h
    split at h
    · simp [Holds] at h; simp [h, r0]
    · split at h
      · simp [Holds] at h; rcases h with h | h <;> simp [h, r0]
      · split at h
        · simp [Holds] at h
        · split at h
          · simp [Holds] at h; rcases h with h | h <;> simp [h, r0]
          · simp [Holds] at h

end CoreV2
