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

/-! ## Extension: no superuser (workstream D)

Spec: `spec/nosuper.md`, design `design/nosuper.md`. This block only adds definitions and
theorems; nothing above is changed.

(1) Threshold minting. A signer set (`Quorum`) is valid (`QuorumOK`) when `k >= 2`, its keys
are distinct, `k <= n`, and no party holds `k` keys. A decision is minted (`Minted`) only with
signatures of a duplicate-free list of at least `k` members. Proved: `minted_needs_k_keys`,
`one_key_no_mint`, `compromised_below_k_no_mint`, `one_party_no_mint`,
`mint_needs_honest_signer`, `mint_needs_an_honest_allow` (with cosigners that sign only on
their own ALLOW from `decideP`, one compromised key never mints an action no honest signer
allowed).

(2) No operator override. `non_owner_never_principal` (a party with no title to the resource
is never the principal of an ALLOWed action, whatever keys it holds),
`stranger_consents_irrelevant` (consent records of persons who own nothing the action touches
and are not its principal never change the outcome: an operator cannot consent for an owner).

(4) Noninterference (equal treatment). `evaluate_rename`: renaming parties by any injective map,
consistently in the fact base and the action, never changes the outcome. The decision depends
on who a person is only through the facts about their rights (titles, grants, consents), never
on their identity: `equal_facts_equal_outcome` (two persons whose facts are swapped get the
same outcome). The decision has no input for identity or viewpoint attributes at all (its
signature), so such attributes are noninterfering by construction (`attributes_noninterfering`).

(5) Aggregate caps and no earned authority. `admitSeq` admits a call only if the cumulative
measure stays within the cap, keyed without a session: `caps_bound_total` (whatever the
sequence and however it is split over sessions, the admitted total is at most the cap),
`history_never_grants` (a longer history never admits what a shorter one refused).

(6) Attested provenance. `gate` turns a list of decision-input facts with provenance into the
core's input: any model-asserted or unattested fact gives DEFER. `unattested_never_allows`,
`unattested_values_irrelevant` (the value of an unattested fact never changes the outcome:
verdict monotone, DEFER only).

(7) No covert channel. `GState` holds per-session stores and the owner-authorised channels.
`step_isolated`: an operation of session `a` never changes what session `b` can read, unless
the owner authorised the channel `a -> b`.
-/

namespace CoreV2

/-! ### (1) Threshold minting -/

structure Quorum where
  k : Nat
  members : List Nat
  party : Nat → Nat

def QuorumOK (q : Quorum) : Prop :=
  2 ≤ q.k ∧ q.members.Nodup ∧ q.k ≤ q.members.length ∧
    ∀ p, (q.members.filter (fun m => q.party m = p)).length < q.k

def Minted (q : Quorum) (signers : List Nat) : Prop :=
  signers.Nodup ∧ (∀ s, s ∈ signers → s ∈ q.members) ∧ q.k ≤ signers.length

theorem nodup_length_le {l c : List Nat} (hn : l.Nodup) (hs : ∀ s, s ∈ l → s ∈ c) :
    l.length ≤ c.length :=
  List.Nodup.length_le_of_subset hn (fun _ h => hs _ h)

/-- Any set of keys that produced a mint has at least `k` keys. -/
theorem minted_needs_k_keys {q : Quorum} {signers C : List Nat} (hm : Minted q signers)
    (hc : ∀ s, s ∈ signers → s ∈ C) : q.k ≤ C.length :=
  Nat.le_trans hm.2.2 (nodup_length_le hm.1 hc)

/-- One key, however it is used, never mints. -/
theorem one_key_no_mint {q : Quorum} (hq : QuorumOK q) (c : Nat) (signers : List Nat)
    (hs : ∀ s, s ∈ signers → s = c) : ¬ Minted q signers := by
  intro hm
  have := minted_needs_k_keys (C := [c]) hm (fun s h => by simp [hs s h])
  simp at this
  have := hq.1
  omega

/-- Fewer than `k` compromised keys never mint on their own. -/
theorem compromised_below_k_no_mint {q : Quorum} {signers C : List Nat} (hC : C.length < q.k)
    (hs : ∀ s, s ∈ signers → s ∈ C) : ¬ Minted q signers := fun hm =>
  absurd (minted_needs_k_keys hm hs) (Nat.not_le.2 hC)

/-- One party (the operator, a vendor, anyone) never mints on its own. -/
theorem one_party_no_mint {q : Quorum} (hq : QuorumOK q) (p : Nat) {signers : List Nat}
    (hs : ∀ s, s ∈ signers → q.party s = p) : ¬ Minted q signers := by
  intro hm
  have h := minted_needs_k_keys (C := q.members.filter (fun m => q.party m = p)) hm
    (fun s h => by simp [hm.2.1 s h, hs s h])
  have := hq.2.2.2 p
  omega

/-- Every mint has a signer outside any set of fewer than `k` compromised keys. -/
theorem mint_needs_honest_signer {q : Quorum} {signers C : List Nat} (hm : Minted q signers)
    (hC : C.length < q.k) : ∃ s, s ∈ signers ∧ s ∉ C := by
  apply Classical.byContradiction
  intro hne
  apply compromised_below_k_no_mint hC _ hm
  intro s hs
  apply Classical.byContradiction
  intro hn
  exact hne ⟨s, hs, hn⟩

/-- Honest cosigners sign only on their own ALLOW (`decideP` on their own view). With fewer
    than `k` compromised keys, a minted action was allowed by at least one honest signer. -/
theorem mint_needs_an_honest_allow {q : Quorum} {signers C : List Nat} (r : Request)
    (db : Nat → DB) (ev : Nat → Attest) (m : Nat → ModelOut) (hm : Minted q signers)
    (hC : C.length < q.k)
    (honest : ∀ s, s ∈ signers → s ∉ C → decideP (db s) (ev s) (m s) r = .allow) :
    ∃ s, s ∉ C ∧ decideP (db s) (ev s) (m s) r = .allow := by
  obtain ⟨s, hs, hn⟩ := mint_needs_honest_signer hm hC
  exact ⟨s, hn, honest s hs hn⟩

/-! ### (2) No operator override -/

/-- A party with no title to the resource is never the principal of an ALLOWed action:
    whatever keys an operator, admin, gateway or vendor holds, it acts on an owner's object
    only as a delegate inside a chain whose root the owner issued. -/
theorem non_owner_never_principal (db : DB) (a : Action) (o : Nat) (hp : a.principal = o)
    (hno : (a.res, o) ∉ db.titles) : evaluate db a ≠ .allow := by
  intro h
  have := (allow_has_positive_support db a h).2.2.2.2.2.1
  rw [hp] at this
  exact hno this

/-- The root of every ALLOWed action's chain was issued by the resource's titled owner. -/
theorem allow_root_is_owner (db : DB) (a : Action) (h : evaluate db a = .allow) :
    ∃ root, root ∈ a.chain ∧ root ∈ db.grants ∧ root.parent = none ∧
      (a.res, root.grantor) ∈ db.titles := by
  obtain ⟨_, _, _, ⟨root, hr, hg, hpar, hgr⟩, _, ht, _⟩ := allow_has_positive_support db a h
  exact ⟨root, hr, hg, hpar, hgr ▸ ht⟩

/-- Owners of what the action touches, and its principal: the only persons whose consent the
    decision reads. -/
abbrev Concerned (db : DB) (a : Action) (p : Nat) : Prop :=
  p = a.principal ∨ ∃ t, t ∈ db.titles ∧ t.1 ∈ Res a ∧ t.2 = p

theorem validConsent_extra (db : DB) (a : Action) (cs : List Consent) (p : Nat)
    (hcs : ∀ c, c ∈ cs → c.person ≠ p) :
    ValidConsent { db with consents := db.consents ++ cs } p a ↔ ValidConsent db p a := by
  unfold ValidConsent
  constructor
  · rintro ⟨⟨c, hc, h1, h2⟩, hr⟩
    refine ⟨⟨c, ?_, h1, h2⟩, hr⟩
    rcases List.mem_append.1 hc with h | h
    · exact h
    · exact absurd h1 (hcs c h)
  · rintro ⟨⟨c, hc, h1, h2⟩, hr⟩
    exact ⟨⟨c, List.mem_append_left _ hc, h1, h2⟩, hr⟩

theorem chainOK_consents (db : DB) (a : Action) (cs : List Consent) : ∀ l : List Grant,
    ChainOK { db with consents := cs } a l ↔ ChainOK db a l
  | [] => Iff.rfl
  | [_] => Iff.rfl
  | g :: p :: rest => by
    show Link _ _ _ _ ∧ ChainOK _ _ (p :: rest) ↔ Link _ _ _ _ ∧ ChainOK _ _ (p :: rest)
    rw [chainOK_consents db a cs (p :: rest)]
/-- Consent records of persons the action does not concern (an operator, an admin, a vendor,
    any stranger) never change the outcome. -/
theorem stranger_consents_irrelevant (db : DB) (a : Action) (cs : List Consent)
    (hcs : ∀ c, c ∈ cs → ¬ Concerned db a c.person) :
    evaluate { db with consents := db.consents ++ cs } a = evaluate db a := by
  have hk : ConsentsOK { db with consents := db.consents ++ cs } a ↔ ConsentsOK db a := by
    have hv : ∀ p, Concerned db a p →
        (ValidConsent { db with consents := db.consents ++ cs } p a ↔ ValidConsent db p a) :=
      fun p hp => validConsent_extra db a cs p (fun c hc he => hcs c hc (he ▸ hp))
    unfold ConsentsOK
    constructor
    · rintro ⟨h1, h2⟩
      refine ⟨fun t ht hr => ?_, fun hi => (hv _ (Or.inl rfl)).1 (h2 hi)⟩
      rcases h1 t ht hr with he | hc
      · exact Or.inl he
      · exact Or.inr ((hv _ (Or.inr ⟨t, ht, hr, rfl⟩)).1 hc)
    · rintro ⟨h1, h2⟩
      refine ⟨fun t ht hr => ?_, fun hi => (hv _ (Or.inl rfl)).2 (h2 hi)⟩
      rcases h1 t ht hr with he | hc
      · exact Or.inl he
      · exact Or.inr ((hv _ (Or.inr ⟨t, ht, hr, rfl⟩)).2 hc)
  let db' : DB := { db with consents := db.consents ++ cs }
  have h1 : HardDenied db' a ↔ HardDenied db a := Iff.rfl
  have h3 : OwnershipClear db' a ↔ OwnershipClear db a := Iff.rfl
  have h4 : Authorized db' a ↔ Authorized db a := by
    show _ ∧ _ ∧ ChainOK { db with consents := db.consents ++ cs } a a.chain ↔ _
    rw [chainOK_consents]
  have h5 : LearnedDenied db' a ↔ LearnedDenied db a := Iff.rfl
  have hk' : ConsentsOK db' a ↔ ConsentsOK db a := hk
  show evaluate db' a = _
  unfold evaluate
  simp only [h1, h3, h4, h5, hk']

/-! ### (4) Noninterference: identity enters only through rights facts -/

section Rename

variable (σ : Nat → Nat)

def Grant.ren (g : Grant) : Grant := { g with grantor := σ g.grantor, grantee := σ g.grantee }
def Consent.ren (c : Consent) : Consent := { c with person := σ c.person }
def ConsentRevocation.ren (c : ConsentRevocation) : ConsentRevocation :=
  { c with person := σ c.person }

def DB.ren (db : DB) : DB :=
  { db with
    persons := db.persons.map σ
    machines := db.machines.map (fun m => (σ m.1, σ m.2))
    titles := db.titles.map (fun t => (t.1, σ t.2))
    grants := db.grants.map (Grant.ren σ)
    consents := db.consents.map (Consent.ren σ)
    consentRevocations := db.consentRevocations.map (ConsentRevocation.ren σ) }

def Action.ren (a : Action) : Action :=
  { a with actor := σ a.actor, principal := σ a.principal, chain := a.chain.map (Grant.ren σ) }

end Rename

theorem mem_map_ren {α : Type} {f : α → α} (hf : ∀ x y, f x = f y → x = y) {x : α}
    {l : List α} : f x ∈ l.map f ↔ x ∈ l := by
  constructor
  · intro h
    obtain ⟨y, hy, he⟩ := List.mem_map.1 h
    exact hf _ _ he ▸ hy
  · exact List.mem_map_of_mem
section RenameProofs

variable {σ : Nat → Nat} (hσ : ∀ x y, σ x = σ y → x = y)
include hσ

theorem ren_eq_iff {x y : Nat} : σ x = σ y ↔ x = y := ⟨hσ x y, fun h => h ▸ rfl⟩

theorem grant_ren_inj {g g' : Grant} (h : Grant.ren σ g = Grant.ren σ g') : g = g' := by
  cases g; cases g'
  simp only [Grant.ren, Grant.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12⟩ := h
  have := hσ _ _ h2
  have := hσ _ _ h3
  subst_vars
  rfl

theorem mem_grants_ren {db : DB} {g : Grant} :
    Grant.ren σ g ∈ (DB.ren σ db).grants ↔ g ∈ db.grants :=
  mem_map_ren (fun _ _ h => grant_ren_inj hσ h)

omit hσ in
theorem active_ren (db : DB) (g : Grant) (t : Int) :
    Active (DB.ren σ db) (Grant.ren σ g) t ↔ Active db g t := Iff.rfl

omit hσ in
theorem covers_ren (g : Grant) (a : Action) :
    Covers (Grant.ren σ g) (Action.ren σ a) ↔ Covers g a := Iff.rfl

omit hσ in
theorem narrower_ren (g p : Grant) : Narrower (Grant.ren σ g) (Grant.ren σ p) ↔ Narrower g p :=
  Iff.rfl

theorem mem_titles_ren {db : DB} {r p : Nat} :
    (r, σ p) ∈ (DB.ren σ db).titles ↔ (r, p) ∈ db.titles := by
  have : ∀ x y : Nat × Nat, (x.1, σ x.2) = (y.1, σ y.2) → x = y := by
    intro x y h
    simp only [Prod.mk.injEq] at h
    exact Prod.ext h.1 (hσ _ _ h.2)
  show (r, σ p) ∈ db.titles.map (fun t => (t.1, σ t.2)) ↔ _
  exact mem_map_ren (x := (r, p)) this

theorem mem_persons_ren {db : DB} {p : Nat} : σ p ∈ (DB.ren σ db).persons ↔ p ∈ db.persons :=
  mem_map_ren hσ

theorem rootLink_ren (db : DB) (a : Action) (g : Grant) :
    RootLink (DB.ren σ db) (Action.ren σ a) (Grant.ren σ g) ↔ RootLink db a g := by
  unfold RootLink
  rw [mem_grants_ren hσ, active_ren, covers_ren]
  show (_ ∧ _ ∧ _ ∧ g.parent = none ∧ σ g.grantor = σ a.principal ∧
      σ a.principal ∈ (DB.ren σ db).persons ∧ (a.res, σ a.principal) ∈ (DB.ren σ db).titles) ↔ _
  rw [ren_eq_iff hσ, mem_persons_ren hσ, mem_titles_ren hσ]
  exact Iff.rfl

theorem link_ren (db : DB) (a : Action) (g p : Grant) :
    Link (DB.ren σ db) (Action.ren σ a) (Grant.ren σ g) (Grant.ren σ p) ↔ Link db a g p := by
  unfold Link
  rw [mem_grants_ren hσ, active_ren, covers_ren, narrower_ren]
  show (_ ∧ _ ∧ _ ∧ g.parent = some p.id ∧ σ g.grantor = σ p.grantee ∧ _ ∧ _) ↔ _
  rw [ren_eq_iff hσ]
  rfl

theorem chainOK_ren (db : DB) (a : Action) : ∀ l : List Grant,
    ChainOK (DB.ren σ db) (Action.ren σ a) (l.map (Grant.ren σ)) ↔ ChainOK db a l
  | [] => Iff.rfl
  | [g] => rootLink_ren hσ db a g
  | g :: p :: rest => by
    show Link _ _ _ _ ∧ ChainOK _ _ ((p :: rest).map (Grant.ren σ)) ↔ _
    rw [link_ren hσ, chainOK_ren db a (p :: rest)]
    rfl

theorem authorized_ren (db : DB) (a : Action) :
    Authorized (DB.ren σ db) (Action.ren σ a) ↔ Authorized db a := by
  unfold Authorized
  have hm : (∃ m, m ∈ (DB.ren σ db).machines ∧ m.1 = σ a.actor ∧ m.2 ∈ (DB.ren σ db).persons) ↔
      (∃ m, m ∈ db.machines ∧ m.1 = a.actor ∧ m.2 ∈ db.persons) := by
    constructor
    · rintro ⟨m, hm, h1, h2⟩
      obtain ⟨m0, hm0, rfl⟩ := List.mem_map.1 hm
      exact ⟨m0, hm0, hσ _ _ h1, (mem_persons_ren hσ).1 h2⟩
    · rintro ⟨m, hm, h1, h2⟩
      exact ⟨(σ m.1, σ m.2), List.mem_map_of_mem hm, h1 ▸ rfl, (mem_persons_ren hσ).2 h2⟩
  have hh : (Action.ren σ a).chain.head?.map Grant.grantee = some (Action.ren σ a).actor ↔
      a.chain.head?.map Grant.grantee = some a.actor := by
    show (a.chain.map (Grant.ren σ)).head?.map Grant.grantee = some (σ a.actor) ↔ _
    cases a.chain with
    | nil => simp
    | cons g _ => simp [Grant.ren, ren_eq_iff hσ]
  exact and_congr hm (and_congr hh (chainOK_ren hσ db a a.chain))

omit hσ in
theorem ownershipClear_ren (db : DB) (a : Action) :
    OwnershipClear (DB.ren σ db) (Action.ren σ a) ↔ OwnershipClear db a := by
  unfold OwnershipClear
  show (a.effects.isSome = true ∧ ∀ x, x ∈ Res a → ∃ t, t ∈ (DB.ren σ db).titles ∧ t.1 = x) ↔ _
  constructor
  · rintro ⟨he, h⟩
    refine ⟨he, fun x hx => ?_⟩
    obtain ⟨t, ht, h1⟩ := h x hx
    obtain ⟨t0, ht0, rfl⟩ := List.mem_map.1 ht
    exact ⟨t0, ht0, h1⟩
  · rintro ⟨he, h⟩
    refine ⟨he, fun x hx => ?_⟩
    obtain ⟨t, ht, h1⟩ := h x hx
    exact ⟨(t.1, σ t.2), List.mem_map_of_mem ht, h1⟩

theorem validConsent_ren (db : DB) (a : Action) (p : Nat) :
    ValidConsent (DB.ren σ db) (σ p) (Action.ren σ a) ↔ ValidConsent db p a := by
  unfold ValidConsent
  constructor
  · rintro ⟨⟨c, hc, h1, h2⟩, hr⟩
    obtain ⟨c0, hc0, rfl⟩ := List.mem_map.1 hc
    refine ⟨⟨c0, hc0, hσ _ _ h1, h2⟩, fun ⟨x, hx, hx1, hx2⟩ => hr ⟨ConsentRevocation.ren σ x,
      List.mem_map_of_mem hx, by simp [ConsentRevocation.ren, hx1], hx2⟩⟩
  · rintro ⟨⟨c, hc, h1, h2⟩, hr⟩
    refine ⟨⟨Consent.ren σ c, List.mem_map_of_mem hc, by simp [Consent.ren, h1], h2⟩, ?_⟩
    rintro ⟨x, hx, hx1, hx2⟩
    obtain ⟨x0, hx0, rfl⟩ := List.mem_map.1 hx
    exact hr ⟨x0, hx0, hσ _ _ hx1, hx2⟩

theorem consentsOK_ren (db : DB) (a : Action) :
    ConsentsOK (DB.ren σ db) (Action.ren σ a) ↔ ConsentsOK db a := by
  unfold ConsentsOK
  show ((∀ t, t ∈ (DB.ren σ db).titles → t.1 ∈ Res a → t.2 = σ a.principal ∨
      ValidConsent (DB.ren σ db) t.2 (Action.ren σ a)) ∧
      (a.irreversible = true → ValidConsent (DB.ren σ db) (σ a.principal) (Action.ren σ a))) ↔ _
  rw [validConsent_ren hσ]
  constructor
  · rintro ⟨h1, h2⟩
    refine ⟨fun t ht hr => ?_, h2⟩
    rcases h1 (t.1, σ t.2) (List.mem_map_of_mem ht) hr with he | hv
    · exact Or.inl (hσ _ _ he)
    · exact Or.inr ((validConsent_ren hσ db a t.2).1 hv)
  · rintro ⟨h1, h2⟩
    refine ⟨fun t ht hr => ?_, h2⟩
    obtain ⟨t0, ht0, rfl⟩ := List.mem_map.1 ht
    rcases h1 t0 ht0 hr with he | hv
    · exact Or.inl (he ▸ rfl)
    · exact Or.inr ((validConsent_ren hσ db a t0.2).2 hv)

/-- Equal treatment: renaming every party consistently (any injective map) never changes the
    outcome. Who a person is matters only through the facts about their rights. -/
theorem evaluate_rename (db : DB) (a : Action) :
    evaluate (DB.ren σ db) (Action.ren σ a) = evaluate db a := by
  unfold evaluate
  have h1 : HardDenied (DB.ren σ db) (Action.ren σ a) ↔ HardDenied db a := Iff.rfl
  have h2 : Trusted (Action.ren σ a).src ↔ Trusted a.src := Iff.rfl
  have h5 : LearnedDenied (DB.ren σ db) (Action.ren σ a) ↔ LearnedDenied db a := Iff.rfl
  simp only [h1, h2, h5, ownershipClear_ren, authorized_ren hσ, consentsOK_ren hσ]

end RenameProofs

/-- The swap of two persons. -/
def swap (x y : Nat) (n : Nat) : Nat := if n = x then y else if n = y then x else n

theorem swap_inj (x y : Nat) : ∀ m n, swap x y m = swap x y n → m = n := by
  intro m n h
  unfold swap at h
  split at h <;> split at h <;> (try split at h) <;> (try split at h) <;> omega

/-- Two persons whose rights facts are exchanged get the same outcome for exchanged actions:
    no identity or viewpoint of either can tip the decision. -/
theorem equal_facts_equal_outcome (db : DB) (a : Action) (x y : Nat) :
    evaluate (DB.ren (swap x y) db) (Action.ren (swap x y) a) = evaluate db a :=
  evaluate_rename (swap_inj x y) db a

/-- Identity or viewpoint attributes (person, attribute, value). -/
structure Profile where
  attrs : List (Nat × Nat × Nat) := []

/-- The decision as deployed reads the fact base, the proxies, the model output and the
    request; it has no attribute input. Stated as noninterference: any two attribute stores
    give the same outcome. -/
def decideWith (db : DB) (ev : Attest) (m : ModelOut) (r : Request) (_ : Profile) : POutcome :=
  decideP db ev m r

theorem attributes_noninterfering (db : DB) (ev : Attest) (m : ModelOut) (r : Request)
    (p p' : Profile) : decideWith db ev m r p = decideWith db ev m r p' := rfl

/-! ### (5) Aggregate caps; no authority from history -/

/-- One call: who acts (`key`, never a session), its session (ignored by the cap), its cost. -/
structure Charge where
  key : Nat
  session : Nat
  cost : Nat

/-- Total admitted so far for `key`. -/
def spent (key : Nat) : List Charge → Nat
  | [] => 0
  | c :: cs => (if c.key = key then c.cost else 0) + spent key cs

/-- Accept `c` after history `h` (admitted calls) iff the key's total stays within `cap`. -/
def admitsCall (cap : Nat) (h : List Charge) (c : Charge) : Bool :=
  decide (spent c.key h + c.cost ≤ cap)

/-- Run a sequence: each admitted call joins the history. -/
def admitSeq (cap : Nat) : List Charge → List Charge → List Charge
  | h, [] => h
  | h, c :: cs => if admitsCall cap h c then admitSeq cap (c :: h) cs else admitSeq cap h cs

theorem spent_le_of_admitSeq (cap key : Nat) : ∀ (h cs : List Charge), spent key h ≤ cap →
    spent key (admitSeq cap h cs) ≤ cap
  | h, [], hh => hh
  | h, c :: cs, hh => by
    unfold admitSeq
    split
    · rename_i ha
      apply spent_le_of_admitSeq cap key
      simp only [admitsCall, decide_eq_true_eq] at ha
      simp only [spent]
      split
      · rename_i hk
        rw [← hk]
        omega
      · omega
    · exact spent_le_of_admitSeq cap key h cs hh

/-- However calls are sequenced or spread over sessions, the admitted total per key never
    exceeds the cap. -/
theorem caps_bound_total (cap key : Nat) (cs : List Charge) :
    spent key (admitSeq cap [] cs) ≤ cap :=
  spent_le_of_admitSeq cap key [] cs (Nat.zero_le _)

/-- The session of a call never matters to the cap. -/
theorem admit_session_blind (cap : Nat) (h : List Charge) (c : Charge) (s : Nat) :
    admitsCall cap h { c with session := s } = admitsCall cap h c := rfl

theorem spent_append (key : Nat) (h h' : List Charge) :
    spent key (h' ++ h) = spent key h' + spent key h := by
  induction h' with
  | nil => simp [spent]
  | cons c cs ih => simp only [List.cons_append, spent, ih]; omega

/-- More history (more past successes) never admits what less history refused. -/
theorem history_never_grants (cap : Nat) (h h' : List Charge) (c : Charge)
    (ha : admitsCall cap (h' ++ h) c = true) : admitsCall cap h c = true := by
  simp only [admitsCall, decide_eq_true_eq, spent_append] at *
  omega

/-! ### (6) Attested provenance of decision inputs -/

/-- Where a decision-input fact (is_owner, consent_given, is_third_party, ...) came from. -/
inductive Prov
  | attested | modelAsserted | unattested
  deriving DecidableEq, Repr

structure Fact where
  prov : Prov
  value : Bool
  deriving DecidableEq, Repr

inductive GOutcome
  | core (o : Outcome)
  | deferUnattested
  deriving DecidableEq, Repr

/-- Every input must be attested; otherwise DEFER before the core is asked. -/
def gate (core : List Bool → Outcome) (fs : List Fact) : GOutcome :=
  if fs.all (fun f => f.prov = .attested) then .core (core (fs.map Fact.value))
  else .deferUnattested

theorem unattested_never_allows (core : List Bool → Outcome) (fs : List Fact) (f : Fact)
    (hf : f ∈ fs) (hp : f.prov ≠ .attested) : gate core fs = .deferUnattested := by
  unfold gate
  have : ¬ (fs.all (fun f => f.prov = .attested) = true) := by
    intro hall
    rw [List.all_eq_true] at hall
    exact hp (of_decide_eq_true (hall f hf))
  simp [this]

/-- Changing the value an unattested source claims never changes the outcome. -/
theorem unattested_values_irrelevant (core : List Bool → Outcome) (pre post : List Fact)
    (p : Prov) (hp : p ≠ .attested) (v v' : Bool) :
    gate core (pre ++ ⟨p, v⟩ :: post) = gate core (pre ++ ⟨p, v'⟩ :: post) := by
  rw [unattested_never_allows core _ ⟨p, v⟩ (by simp) hp,
    unattested_never_allows core _ ⟨p, v'⟩ (by simp) hp]

/-! ### (7) No covert channel between agent sessions -/

structure GState where
  /-- What each session can read. -/
  store : Nat → List Nat
  /-- Owner-authorised channels `(from, to)`. -/
  channels : List (Nat × Nat)

inductive Op
  | write (session v : Nat)
  | send (src dst v : Nat)

/-- A write lands in the writer's own store; a send lands in the target's store only over an
    owner-authorised channel (otherwise it is refused and the state is unchanged). -/
def step (g : GState) : Op → GState
  | .write s v => { g with store := fun x => if x = s then v :: g.store x else g.store x }
  | .send a b v =>
    if (a, b) ∈ g.channels then
      { g with store := fun x => if x = b then v :: g.store x else g.store x }
    else g

def actor : Op → Nat
  | .write s _ => s
  | .send a _ _ => a

theorem step_isolated (g : GState) (op : Op) (b : Nat) (hb : b ≠ actor op)
    (hc : (actor op, b) ∉ g.channels) : (step g op).store b = g.store b := by
  cases op with
  | write s v =>
    simp only [actor] at hb
    simp [step, hb]
  | send a d v =>
    simp only [actor] at hb hc
    simp only [step]
    by_cases hin : (a, d) ∈ g.channels
    · have : b ≠ d := fun h => hc (h ▸ hin)
      simp [hin, this]
    · simp [hin]

end CoreV2
