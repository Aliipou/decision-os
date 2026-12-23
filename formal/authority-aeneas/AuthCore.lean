/-
The attenuation core of `crates/dos-authority/src/attn.rs`, written over plain Lean data, and its
link to `formal/authority/Authority.lean` (status/refine-authority.md). Core Lean only.

`Refinement.lean` (CI, on the Aeneas extraction) proves that every function of `attn.rs` returns
exactly the value of the function of the same name here (`sCovers`, `sScopeWithin`,
`sRightsSubset`, `sAttn`, `sBinding`, `sAnyExpired`, `sAnyStale`). This file proves what those
values mean in `Authority.lean`:
  * `sCovers_eq`, `sScopeCovers_eq`, `sScopeWithin_iff`: coverage is `Authority.covers`;
  * `sRightsSubset_iff`: the flag-wise subset is list inclusion of the rights;
  * `sAttn_none_iff`: the core accepts a link exactly when `Authority.attenuates` holds;
  * `shell_links_ok`: the links the shell accepts (core binding + attenuation verdicts, with
    the three comparisons read faithfully) satisfy `Authority.linksOk`;
  * `shell_verify`: a chain the shell accepts satisfies `Authority.verify`;
  * `shell_grants_within_root`: what the shell grants is within the root (`grants_within_root`);
  * `shell_attenuates_monotone`: `attenuates_monotone` for the core verdict;
  * witnesses (`witness_*`): the hypotheses are satisfiable and the core refuses bad links.
-/
import Authority

namespace AuthCore

open Authority

/-- `attn::Rights`: one flag per right. -/
structure RightsF where
  delegate : Bool
  execute : Bool
  modelInvoke : Bool
  network : Bool
  policyModify : Bool
  read : Bool
  spawn : Bool
  write : Bool
  deriving DecidableEq, Repr

def flag (r : RightsF) : Right → Bool
  | .delegate => r.delegate
  | .execute => r.execute
  | .modelInvoke => r.modelInvoke
  | .network => r.network
  | .policyModify => r.policyModify
  | .read => r.read
  | .spawn => r.spawn
  | .write => r.write

def allRights : List Right :=
  [.delegate, .execute, .modelInvoke, .network, .policyModify, .read, .spawn, .write]

theorem mem_allRights (r : Right) : r ∈ allRights := by cases r <;> decide

/-- The rights of a flag set, as `Authority.lean` lists them. -/
def absRights (r : RightsF) : List Right := allRights.filter (flag r)

theorem mem_absRights (r : RightsF) (x : Right) : x ∈ absRights r ↔ flag r x = true := by
  simp only [absRights, List.mem_filter]
  exact ⟨fun h => h.2, fun h => ⟨mem_allRights x, h⟩⟩

/-- `attn::rights_subset`. -/
def sRightsSubset (c p : RightsF) : Bool :=
  (!c.delegate || p.delegate) && (!c.execute || p.execute) &&
  (!c.modelInvoke || p.modelInvoke) && (!c.network || p.network) &&
  (!c.policyModify || p.policyModify) && (!c.read || p.read) &&
  (!c.spawn || p.spawn) && (!c.write || p.write)

theorem implies_iff (a b : Bool) : (!a || b) = true ↔ (a = true → b = true) := by
  cases a <;> cases b <;> decide

theorem sRightsSubset_iff (c p : RightsF) :
    sRightsSubset c p = true ↔ ∀ x ∈ absRights c, x ∈ absRights p := by
  simp only [mem_absRights]
  simp only [sRightsSubset, Bool.and_eq_true, implies_iff]
  constructor
  · rintro ⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩ x hx
    cases x
    · exact h1 hx
    · exact h2 hx
    · exact h3 hx
    · exact h4 hx
    · exact h5 hx
    · exact h6 hx
    · exact h7 hx
    · exact h8 hx
  · intro h
    exact ⟨⟨⟨⟨⟨⟨⟨h .delegate, h .execute⟩, h .modelInvoke⟩, h .network⟩, h .policyModify⟩,
      h .read⟩, h .spawn⟩, h .write⟩

/-- `attn::bytes_eq`. -/
def sBytesEq : List Nat → List Nat → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | x :: xs, y :: ys => if x = y then sBytesEq xs ys else false

theorem sBytesEq_eq : ∀ (a b : List Nat), sBytesEq a b = decide (a = b)
  | [], [] => rfl
  | [], _ :: _ => rfl
  | _ :: _, [] => rfl
  | x :: xs, y :: ys => by
    by_cases h : x = y
    · subst h
      simp only [sBytesEq, ↓reduceIte, sBytesEq_eq xs ys, List.cons.injEq, true_and]
    · simp only [sBytesEq, h, ↓reduceIte, List.cons.injEq, false_and, decide_false]

/-- `attn::is_prefix`. -/
def sIsPrefix : List Nat → List Nat → Bool
  | [], _ => true
  | _ :: _, [] => false
  | x :: xs, y :: ys => if x = y then sIsPrefix xs ys else false

theorem sIsPrefix_eq : ∀ (a b : List Nat), sIsPrefix a b = isPrefix a b
  | [], _ => rfl
  | _ :: _, [] => rfl
  | x :: xs, y :: ys => by
    by_cases h : x = y
    · subst h
      simp only [sIsPrefix, ↓reduceIte, sIsPrefix_eq xs ys, isPrefix, decide_true, Bool.true_and]
    · simp only [sIsPrefix, h, ↓reduceIte, isPrefix, decide_false, Bool.false_and]

/-- `attn::covers`. -/
def sCovers : Res → Res → Bool
  | .exact a, .exact b => sBytesEq a b
  | .exact _, .pat _ => false
  | .pat p, .exact s => sIsPrefix p s
  | .pat p, .pat q => sIsPrefix p q

theorem sCovers_eq (p c : Res) : sCovers p c = covers p c := by
  cases p <;> cases c <;> simp only [sCovers, covers, sBytesEq_eq, sIsPrefix_eq]

/-- `attn::scope_covers`. -/
def sScopeCovers : List Res → Res → Bool
  | [], _ => false
  | q :: tl, x => if sCovers q x then true else sScopeCovers tl x

theorem sScopeCovers_eq : ∀ (sc : List Res) (x : Res), sScopeCovers sc x = scopeCovers sc x
  | [], x => by simp [sScopeCovers, scopeCovers]
  | q :: tl, x => by
    have ih := sScopeCovers_eq tl x
    simp only [scopeCovers] at ih ⊢
    by_cases h : covers q x = true
    · simp only [sScopeCovers, sCovers_eq, h, ↓reduceIte]
      exact (decide_eq_true ⟨q, List.mem_cons_self .., h⟩).symm
    · simp only [sScopeCovers, sCovers_eq, h, ↓reduceIte, Bool.false_eq_true, ih]
      apply decide_eq_decide.mpr
      constructor
      · rintro ⟨t, ht, htx⟩; exact ⟨t, List.mem_cons_of_mem _ ht, htx⟩
      · rintro ⟨t, ht, htx⟩
        cases List.mem_cons.mp ht with
        | inl e => subst e; exact absurd htx h
        | inr m => exact ⟨t, m, htx⟩

/-- `attn::scope_within`. -/
def sScopeWithin : List Res → List Res → Bool
  | [], _ => true
  | s :: tl, p => if sScopeCovers p s then sScopeWithin tl p else false

theorem sScopeWithin_iff : ∀ (c p : List Res),
    sScopeWithin c p = true ↔ ∀ s ∈ c, ∃ q ∈ p, covers q s = true
  | [], p => by simp [sScopeWithin]
  | s :: tl, p => by
    have ih := sScopeWithin_iff tl p
    have hs : sScopeCovers p s = true ↔ ∃ q ∈ p, covers q s = true := by
      rw [sScopeCovers_eq]; simp only [scopeCovers, decide_eq_true_eq]
    by_cases h : sScopeCovers p s = true
    · simp only [sScopeWithin, h, ↓reduceIte, ih, List.mem_cons, forall_eq_or_imp]
      exact ⟨fun h2 => ⟨hs.mp h, h2⟩, fun h2 => h2.2⟩
    · simp only [sScopeWithin, h, ↓reduceIte, Bool.false_eq_true, false_iff, List.mem_cons,
        forall_eq_or_imp, not_and]
      intro h2; exact absurd (hs.mpr h2) h

/-- `attn::Body`. -/
structure BodyF where
  rights : RightsF
  scope : List Res
  expires : Int
  epoch : Nat

/-- `attn::AttnError`. -/
inductive AErr
  | parentMismatch | kidMismatch | issuerNotParentSubject
  | parentLacksDelegate | rightsAmplified | resourcesAmplified | expiryExtended | epochLowered
  deriving DecidableEq, Repr

/-- `attn::attenuation` (Rust check order). -/
def sAttn (p c : BodyF) : Option AErr :=
  if !p.rights.delegate then some .parentLacksDelegate
  else if !sRightsSubset c.rights p.rights then some .rightsAmplified
  else if !sScopeWithin c.scope p.scope then some .resourcesAmplified
  else if p.expires < c.expires then some .expiryExtended
  else if c.epoch < p.epoch then some .epochLowered
  else none

/-- `attn::link_binding`. -/
def sBinding (parentIsPrev issuerIsKid kidIsSubject : Bool) : Option AErr :=
  if !parentIsPrev then some .parentMismatch
  else if !issuerIsKid then some .kidMismatch
  else if !kidIsSubject then some .issuerNotParentSubject
  else none

theorem sBinding_none_iff (a b c : Bool) : sBinding a b c = none ↔ a = true ∧ b = true ∧ c = true := by
  cases a <;> cases b <;> cases c <;> decide

/-- A link as `Authority.lean` sees it: the body the core reads, plus kid, subject and link
    (which the shell compares). -/
structure LinkF where
  body : BodyF
  kid : Nat
  subject : Nat
  link : Link

def capOf (l : LinkF) : Cap :=
  ⟨l.kid, l.subject, l.body.scope, absRights l.body.rights, l.body.expires, l.body.epoch, l.link⟩

theorem sAttn_none_iff (p c : LinkF) : sAttn p.body c.body = none ↔ attenuates (capOf p) (capOf c) = true := by
  have h1 : (Right.delegate ∈ (capOf p).rights) ↔ p.body.rights.delegate = true :=
    mem_absRights _ _
  have h2 : (∀ r ∈ (capOf c).rights, r ∈ (capOf p).rights) ↔
      sRightsSubset c.body.rights p.body.rights = true := (sRightsSubset_iff _ _).symm
  have h3 : (∀ s ∈ (capOf c).scope, ∃ q ∈ (capOf p).scope, covers q s = true) ↔
      sScopeWithin c.body.scope p.body.scope = true := (sScopeWithin_iff _ _).symm
  simp only [attenuates, Bool.and_eq_true, decide_eq_true_eq]
  unfold Narrower
  rw [h1, h2, h3]
  show _ ↔ _ ∧ _ ∧ _ ∧ c.body.expires ≤ p.body.expires ∧ p.body.epoch ≤ c.body.epoch
  unfold sAttn
  cases hd : p.body.rights.delegate <;> cases hr : sRightsSubset c.body.rights p.body.rights <;>
    cases hs : sScopeWithin c.body.scope p.body.scope <;>
    simp only [Bool.not_false, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      reduceCtorEq, false_iff, true_and, false_and, and_false, not_false_eq_true, and_true]
  by_cases he : p.body.expires < c.body.expires
  · simp only [he, ↓reduceIte, reduceCtorEq, false_iff]; omega
  · by_cases hp : c.body.epoch < p.body.epoch
    · simp only [he, hp, ↓reduceIte, reduceCtorEq, false_iff]; omega
    · simp only [he, hp, ↓reduceIte, true_iff]; omega

/-- `attenuates_monotone` for the core verdict. -/
theorem shell_attenuates_monotone (p c : LinkF) (h : sAttn p.body c.body = none) :
    Right.delegate ∈ (capOf p).rights ∧
    (∀ r ∈ (capOf c).rights, r ∈ (capOf p).rights) ∧
    (∀ s ∈ (capOf c).scope, ∃ q ∈ (capOf p).scope, covers q s = true) ∧
    (capOf c).expires ≤ (capOf p).expires ∧
    (capOf p).epoch ≤ (capOf c).epoch :=
  attenuates_monotone _ _ ((sAttn_none_iff p c).mp h)

/-- What the shell reads for one delegated link, besides the body: the three comparisons of
    the context binding. -/
structure Binding where
  parentIsPrev : Bool
  issuerIsKid : Bool
  kidIsSubject : Bool

/-- The comparisons were read faithfully (the parent field against the computed id of the
    previous link, the kid against the previous subject). -/
def Faithful (env : Env) (p c : LinkF) (b : Binding) : Prop :=
  b.parentIsPrev = decide (c.link = Link.delegated (env.capId (capOf p))) ∧
  b.kidIsSubject = decide (c.kid = p.subject)

/-- `verify_inner` step 3 as the shell runs it: for each link after `p`, the core's binding
    verdict and attenuation verdict are both `none`. -/
def ShellLinks (env : Env) : LinkF → List (LinkF × Binding) → Prop
  | _, [] => True
  | p, (c, b) :: cs =>
    Faithful env p c b ∧ sBinding b.parentIsPrev b.issuerIsKid b.kidIsSubject = none ∧
      sAttn p.body c.body = none ∧ ShellLinks env c cs

theorem shell_links_ok (env : Env) :
    ∀ (p : LinkF) (cs : List (LinkF × Binding)),
      ShellLinks env p cs → linksOk env (capOf p) (cs.map (fun x => capOf x.1)) = true
  | _, [], _ => rfl
  | p, (c, b) :: cs, ⟨⟨hp, hk⟩, hb, ha, hrest⟩ => by
    obtain ⟨b1, _, b3⟩ := (sBinding_none_iff _ _ _).mp hb
    rw [hp] at b1; rw [hk] at b3
    simp only [List.map_cons, linksOk, Bool.and_eq_true, decide_eq_true_eq]
    refine ⟨⟨⟨of_decide_eq_true b3, of_decide_eq_true b1⟩, (sAttn_none_iff p c).mp ha⟩,
      shell_links_ok env c cs hrest⟩

/-- `attn::any_expired` over the (expiry, epoch) of each link. -/
def sAnyExpired (now : Int) : List (Int × Nat) → Bool
  | [] => false
  | (e, _) :: tl => if e ≤ now then true else sAnyExpired now tl

/-- `attn::any_stale`. -/
def sAnyStale (m : Nat) : List (Int × Nat) → Bool
  | [] => false
  | (_, ep) :: tl => if ep < m then true else sAnyStale m tl

def lives (ls : List LinkF) : List (Int × Nat) := ls.map (fun l => (l.body.expires, l.body.epoch))

theorem sAnyExpired_false : ∀ (now : Int) (ls : List LinkF),
    sAnyExpired now (lives ls) = false → ∀ c ∈ ls, now < c.body.expires
  | _, [], _ => by intro c hc; simp at hc
  | now, l :: ls, h => by
    simp only [lives, List.map_cons, sAnyExpired] at h
    by_cases he : l.body.expires ≤ now
    · simp only [he, ↓reduceIte, Bool.true_eq_false] at h
    · simp only [he, ↓reduceIte] at h
      intro c hc
      cases List.mem_cons.mp hc with
      | inl e => subst e; omega
      | inr m => exact sAnyExpired_false now ls h c m

theorem sAnyStale_false : ∀ (m : Nat) (ls : List LinkF),
    sAnyStale m (lives ls) = false → ∀ c ∈ ls, m ≤ c.body.epoch
  | _, [], _ => by intro c hc; simp at hc
  | m, l :: ls, h => by
    simp only [lives, List.map_cons, sAnyStale] at h
    by_cases he : l.body.epoch < m
    · simp only [he, ↓reduceIte, Bool.true_eq_false] at h
    · simp only [he, ↓reduceIte] at h
      intro c hc
      cases List.mem_cons.mp hc with
      | inl e => subst e; omega
      | inr mm => exact sAnyStale_false m ls h c mm

/-- Everything `verify_inner` checks, with the core's verdicts for steps 3 to 5 (structure,
    root trust and revocation are the shell's own comparisons and store answers). -/
structure ShellAccepts (env : Env) (now : Int) (root : LinkF) (rest : List (LinkF × Binding)) :
    Prop where
  len : rest.length + 1 ≤ maxChainLen
  rootLink : root.link = Link.root
  trusted : env.trustedRoot root.kid = true
  links : ShellLinks env root rest
  alive : sAnyExpired now (lives (root :: rest.map Prod.fst)) = false
  fresh : sAnyStale env.minEpoch (lives (root :: rest.map Prod.fst)) = false
  unrevoked : ∀ c ∈ root :: rest.map Prod.fst, env.revoked (env.capId (capOf c)) = false

theorem shell_verify (env : Env) (now : Int) (root : LinkF) (rest : List (LinkF × Binding))
    (h : ShellAccepts env now root rest) :
    verify env now (capOf root :: rest.map (fun x => capOf x.1)) = true := by
  have hal := sAnyExpired_false now _ h.alive
  have hfr := sAnyStale_false env.minEpoch _ h.fresh
  simp only [verify, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, Bool.not_eq_true',
    List.any_eq_false, List.length_cons, List.length_map]
  refine ⟨⟨⟨⟨⟨⟨h.len, ?_⟩, h.trusted⟩, shell_links_ok env root rest h.links⟩, ?_⟩, ?_⟩, ?_⟩
  · simp only [capOf]; exact h.rootLink
  · intro x hx
    simp only [List.mem_cons, List.mem_map] at hx
    rcases hx with rfl | ⟨y, hy, rfl⟩
    · exact hal root (List.mem_cons_self ..)
    · exact hal y.1 (List.mem_cons_of_mem _ (List.mem_map_of_mem hy))
  · intro x hx
    simp only [List.mem_cons, List.mem_map] at hx
    rcases hx with rfl | ⟨y, hy, rfl⟩
    · exact hfr root (List.mem_cons_self ..)
    · exact hfr y.1 (List.mem_cons_of_mem _ (List.mem_map_of_mem hy))
  · intro x hx
    simp only [List.mem_cons, List.mem_map] at hx
    rcases hx with rfl | ⟨y, hy, rfl⟩
    · simp [h.unrevoked root (List.mem_cons_self ..)]
    · simp [h.unrevoked y.1 (List.mem_cons_of_mem _ (List.mem_map_of_mem hy))]

/-- The leaf of the chain the shell checked. -/
def leafOf : LinkF → List (LinkF × Binding) → LinkF
  | r, [] => r
  | _, x :: xs => leafOf x.1 xs

theorem getLast_capOf : ∀ (root : LinkF) (rest : List (LinkF × Binding)),
    (capOf root :: rest.map (fun x => capOf x.1)).getLast? = some (capOf (leafOf root rest))
  | _, [] => rfl
  | root, x :: xs => by
    rw [List.map_cons, List.getLast?_cons_cons]
    exact getLast_capOf x.1 xs

/-- The PDP grant check, as the shell runs it on the leaf: `rights_subset` of the requested
    rights and `scope_covers` of the exact resource, both from the core. -/
theorem shell_grants (env : Env) (now : Int) (root : LinkF) (rest : List (LinkF × Binding))
    (h : ShellAccepts env now root rest) (req : RightsF) (res : List Nat)
    (hr : sRightsSubset req (leafOf root rest).body.rights = true)
    (hs : sScopeCovers (leafOf root rest).body.scope (Res.exact res) = true)
    (x : Right) (hx : x ∈ absRights req) :
    grants env now (capOf root :: rest.map (fun x => capOf x.1)) x res = true := by
  simp only [grants, shell_verify env now root rest h, Bool.true_and, getLast_capOf,
    Bool.and_eq_true, decide_eq_true_eq]
  refine ⟨(sRightsSubset_iff _ _).mp hr x hx, ?_⟩
  rw [← sScopeCovers_eq]; exact hs

/-- `grants_within_root` for what the shell grants: every requested right is a root right, the
    resource is in the root's scope, and the root is unexpired. -/
theorem shell_grants_within_root (env : Env) (now : Int) (root : LinkF)
    (rest : List (LinkF × Binding)) (h : ShellAccepts env now root rest) (req : RightsF)
    (res : List Nat) (hr : sRightsSubset req (leafOf root rest).body.rights = true)
    (hs : sScopeCovers (leafOf root rest).body.scope (Res.exact res) = true)
    (x : Right) (hx : x ∈ absRights req) :
    x ∈ absRights root.body.rights ∧ scopeCovers root.body.scope (Res.exact res) = true ∧
      now < root.body.expires :=
  grants_within_root env now (capOf root) _ x res (shell_grants env now root rest h req res hr hs x hx)

/-! ### Non-vacuity -/

def rNone : RightsF := ⟨false, false, false, false, false, false, false, false⟩
def wRootL : LinkF :=
  ⟨⟨{ rNone with delegate := true, read := true, write := true }, [Res.pat [7]], 1000, 0⟩, 1, 2,
    Link.root⟩
def wChildL : LinkF :=
  ⟨⟨{ rNone with read := true }, [Res.pat [7, 8]], 900, 1⟩, 2, 3, Link.delegated 102⟩
def wBind : Binding := ⟨true, true, true⟩

theorem witness_accepts : ShellAccepts wEnv 10 wRootL [(wChildL, wBind)] := by
  refine ⟨by decide, rfl, rfl, ?_, by decide, by decide, ?_⟩
  · refine ⟨⟨?_, ?_⟩, by decide, by decide, trivial⟩
    · simp [wBind, wChildL, wEnv, capOf, wRootL]
    · simp [wBind, wChildL, wRootL]
  · intro c hc; simp only [List.map_cons, List.map_nil, List.mem_cons, List.not_mem_nil, or_false] at hc
    rcases hc with rfl | rfl <;> rfl

theorem witness_grants_read :
    grants wEnv 10 (capOf wRootL :: [(wChildL, wBind)].map (fun x => capOf x.1)) Right.read
      [7, 8, 9] = true :=
  shell_grants wEnv 10 wRootL _ witness_accepts { rNone with read := true } [7, 8, 9]
    (by decide) (by decide) Right.read (by decide)

theorem witness_amplifying_refused :
    sAttn wRootL.body { wChildL.body with rights := { rNone with read := true, execute := true } }
      = some .rightsAmplified := by decide

theorem witness_longer_refused :
    sAttn wRootL.body { wChildL.body with expires := 1001 } = some .expiryExtended := by decide

theorem witness_unbound_refused : sBinding false true true = some .parentMismatch := by decide

end AuthCore
