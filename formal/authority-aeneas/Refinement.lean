/-
Authority refinement: the Aeneas extraction of the REAL `crates/dos-authority/src/attn.rs`
computes, for every input, with no panic and no divergence, exactly the functions of
`AuthCore.lean`, and so (by `AuthCore`'s theorems) `Authority.lean`'s `covers`, `attenuates`,
`linksOk`, `verify` and `grants`. Results on the extracted code: `rust_attenuates_monotone`,
`rust_links_ok`, `rust_grants_within_root` (status/refine-authority.md for the exact scope).

Built only in CI (`.github/workflows/refine-authority.yml`), against the extraction of the commit
under test. The workflow rewrites the `import V.` prefix below per variant (original and each
mutant); nothing else in this file changes between variants.

Proof style (learned on the FDK layer, CI runs 51104932955 / 51165513673): every generated
definition is unfolded (equation lemma, `unfold`, or `simp only`); a case is picked with a case
lemma and the field rewritten with `simp only [h]` (never `cases h : term`, whose `generalize`
can be rejected); every comparison is split in the generated (scalar) form and in the model
(`.val`) form, which are definitionally equal, and both are rewritten with `eq_true`/`eq_false`.
-/
import Aeneas
import V.DosAuthority.Funs
import AuthCore

open Aeneas Aeneas.Std Result

namespace AuthRefine

open AuthCore

/-- Unfold one generated definition, whatever equation form Aeneas/Lean produced for it. -/
macro "auth_unfold" f:ident : tactic =>
  `(tactic| first | (rw [$f:ident]) | (unfold $f:ident) | (simp only [$f:ident]))

/-- Normalise the literal-valued conditions and binds left after a case has been rewritten. -/
macro "auth_norm" : tactic =>
  `(tactic| simp only [↓reduceIte, Bool.not_true, Bool.not_false, Bool.false_eq_true,
    Bool.true_or, Bool.false_or, Bool.or_true, Bool.or_false, Bool.true_and, Bool.false_and,
    Bool.and_true, Bool.and_false, decide_true, decide_false, bind_ok, bind_tc_ok,
    eq_self_iff_true, reduceCtorEq, not_true, not_false_eq_true, true_and, false_and, and_true,
    and_false, true_or, false_or, or_true, or_false, Option.map_none, Option.map_some])

theorem bool_cases (b : Bool) : b = true ∨ b = false := by
  cases b
  · exact Or.inr rfl
  · exact Or.inl rfl

theorem bool_cases_ff (b : Bool) : b = false ∨ b = true := by
  cases b
  · exact Or.inl rfl
  · exact Or.inr rfl

theorem u8_eq_iff (x y : Std.U8) : x = y ↔ x.val = y.val := by
  first
  | exact UScalar.eq_equiv x y
  | exact ⟨fun h => h ▸ rfl, fun h => UScalar.eq_imp _ _ h⟩

/-! ### Abstraction of the generated types -/

abbrev Rights := dos_authority.attn.Rights
abbrev Bytes := dos_authority.attn.Bytes
abbrev Res := dos_authority.attn.Res
abbrev Scope := dos_authority.attn.Scope
abbrev Body := dos_authority.attn.Body
abbrev Lives := dos_authority.attn.Lives
abbrev AttnError := dos_authority.attn.AttnError

def absR (r : Rights) : RightsF :=
  ⟨r.delegate, r.execute, r.model_invoke, r.network, r.policy_modify, r.read, r.spawn, r.write⟩

theorem absR_delegate (r : Rights) : (absR r).delegate = r.delegate := rfl

def absB : Bytes → List Nat
  | .Nil => []
  | .Cons x tl => x.val :: absB tl

def absRes : Res → Authority.Res
  | .Exact b => .exact (absB b)
  | .Pat b => .pat (absB b)

def absScope : Scope → List Authority.Res
  | .Nil => []
  | .Cons r tl => absRes r :: absScope tl

def absBody (b : Body) : BodyF := ⟨absR b.rights, absScope b.scope, b.expires.val, b.epoch.val⟩

def absLives : Lives → List (Int × Nat)
  | .Nil => []
  | .Cons e ep tl => (e.val, ep.val) :: absLives tl

def concE : AErr → AttnError
  | .parentMismatch => .ParentMismatch
  | .kidMismatch => .KidMismatch
  | .issuerNotParentSubject => .IssuerNotParentSubject
  | .parentLacksDelegate => .ParentLacksDelegate
  | .rightsAmplified => .RightsAmplified
  | .resourcesAmplified => .ResourcesAmplified
  | .expiryExtended => .ExpiryExtended
  | .epochLowered => .EpochLowered

/-! ### Every function of `attn.rs` computes its `AuthCore` counterpart -/

theorem bytes_eq_spec : ∀ (a c : Bytes),
    dos_authority.attn.bytes_eq a c = ok (sBytesEq (absB a) (absB c))
  | .Nil, .Nil => by auth_unfold dos_authority.attn.bytes_eq; first | rfl | (simp [absB, sBytesEq]; done)
  | .Nil, .Cons _ _ => by auth_unfold dos_authority.attn.bytes_eq; first | rfl | (simp [absB, sBytesEq]; done)
  | .Cons _ _, .Nil => by auth_unfold dos_authority.attn.bytes_eq; first | rfl | (simp [absB, sBytesEq]; done)
  | .Cons x xs, .Cons y ys => by
    have ih := bytes_eq_spec xs ys
    auth_unfold dos_authority.attn.bytes_eq
    simp only [absB, sBytesEq]
    by_cases h : x = y
    · have h' : x.val = y.val := (u8_eq_iff x y).mp h
      simp only [eq_true h, eq_true h', ↓reduceIte]; exact ih
    · have h' : ¬ x.val = y.val := fun e => h ((u8_eq_iff x y).mpr e)
      simp only [eq_false h, eq_false h', ↓reduceIte]

theorem is_prefix_spec : ∀ (p s : Bytes),
    dos_authority.attn.is_prefix p s = ok (sIsPrefix (absB p) (absB s))
  | .Nil, s => by auth_unfold dos_authority.attn.is_prefix; first | rfl | (simp [absB, sIsPrefix]; done)
  | .Cons _ _, .Nil => by auth_unfold dos_authority.attn.is_prefix; first | rfl | (simp [absB, sIsPrefix]; done)
  | .Cons x xs, .Cons y ys => by
    have ih := is_prefix_spec xs ys
    auth_unfold dos_authority.attn.is_prefix
    simp only [absB, sIsPrefix]
    by_cases h : x = y
    · have h' : x.val = y.val := (u8_eq_iff x y).mp h
      simp only [eq_true h, eq_true h', ↓reduceIte]; exact ih
    · have h' : ¬ x.val = y.val := fun e => h ((u8_eq_iff x y).mpr e)
      simp only [eq_false h, eq_false h', ↓reduceIte]

theorem covers_spec (p c : Res) :
    dos_authority.attn.covers p c = ok (sCovers (absRes p) (absRes c)) := by
  auth_unfold dos_authority.attn.covers
  cases p <;> cases c <;>
    simp only [absRes, sCovers, bytes_eq_spec, is_prefix_spec]

theorem scope_covers_spec : ∀ (sc : Scope) (x : Res),
    dos_authority.attn.scope_covers sc x = ok (sScopeCovers (absScope sc) (absRes x))
  | .Nil, x => by
    auth_unfold dos_authority.attn.scope_covers; first | rfl | (simp [absScope, sScopeCovers]; done)
  | .Cons q tl, x => by
    have ih := scope_covers_spec tl x
    auth_unfold dos_authority.attn.scope_covers
    simp only [absScope, sScopeCovers, covers_spec, bind_ok, bind_tc_ok]
    rcases bool_cases (sCovers (absRes q) (absRes x)) with h | h <;>
      simp only [h, ↓reduceIte, Bool.false_eq_true] <;> first | rfl | exact ih

theorem scope_within_spec : ∀ (c p : Scope),
    dos_authority.attn.scope_within c p = ok (sScopeWithin (absScope c) (absScope p))
  | .Nil, p => by
    auth_unfold dos_authority.attn.scope_within; first | rfl | (simp [absScope, sScopeWithin]; done)
  | .Cons s tl, p => by
    have ih := scope_within_spec tl p
    auth_unfold dos_authority.attn.scope_within
    simp only [absScope, sScopeWithin, scope_covers_spec, bind_ok, bind_tc_ok]
    rcases bool_cases (sScopeCovers (absScope p) (absRes s)) with h | h <;>
      simp only [h, ↓reduceIte, Bool.false_eq_true] <;> first | rfl | exact ih

theorem implies_spec (a b : Bool) : dos_authority.attn.implies a b = ok (!a || b) := by
  auth_unfold dos_authority.attn.implies
  cases a <;> cases b <;> auth_norm

theorem rights_subset_spec (c p : Rights) :
    dos_authority.attn.rights_subset c p = ok (sRightsSubset (absR c) (absR p)) := by
  auth_unfold dos_authority.attn.rights_subset
  simp only [implies_spec, bind_ok, bind_tc_ok, sRightsSubset, absR]
  rcases bool_cases (!c.delegate || p.delegate) with h1 | h1 <;> simp only [h1] <;> try auth_norm
  all_goals rcases bool_cases (!c.execute || p.execute) with h2 | h2 <;> simp only [h2] <;>
    try auth_norm
  all_goals rcases bool_cases (!c.model_invoke || p.model_invoke) with h3 | h3 <;>
    simp only [h3] <;> try auth_norm
  all_goals rcases bool_cases (!c.network || p.network) with h4 | h4 <;> simp only [h4] <;>
    try auth_norm
  all_goals rcases bool_cases (!c.policy_modify || p.policy_modify) with h5 | h5 <;>
    simp only [h5] <;> try auth_norm
  all_goals rcases bool_cases (!c.read || p.read) with h6 | h6 <;> simp only [h6] <;>
    try auth_norm
  all_goals rcases bool_cases (!c.spawn || p.spawn) with h7 | h7 <;> simp only [h7] <;>
    try auth_norm

theorem attenuation_spec (p c : Body) :
    dos_authority.attn.attenuation p c = ok ((sAttn (absBody p) (absBody c)).map concE) := by
  auth_unfold dos_authority.attn.attenuation
  simp only [sAttn, absBody, absR_delegate]
  rcases bool_cases_ff p.rights.delegate with hd | hd <;> simp only [hd]
  · auth_norm; rfl
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, not_true, rights_subset_spec,
    bind_ok, bind_tc_ok]
  rcases bool_cases_ff (sRightsSubset (absR c.rights) (absR p.rights)) with hr | hr <;>
    simp only [hr]
  · auth_norm; rfl
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, not_true, scope_within_spec,
    bind_ok, bind_tc_ok]
  rcases bool_cases_ff (sScopeWithin (absScope c.scope) (absScope p.scope)) with hs | hs <;>
    simp only [hs]
  · auth_norm; rfl
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, not_true]
  by_cases he : c.expires > p.expires
  · have he' : p.expires.val < c.expires.val := he
    simp only [eq_true he, eq_true he', ↓reduceIte]; rfl
  · have he' : ¬ p.expires.val < c.expires.val := he
    simp only [eq_false he, eq_false he', ↓reduceIte]
    by_cases hp : c.epoch < p.epoch
    · have hp' : c.epoch.val < p.epoch.val := hp
      simp only [eq_true hp, eq_true hp', ↓reduceIte]; rfl
    · have hp' : ¬ c.epoch.val < p.epoch.val := hp
      simp only [eq_false hp, eq_false hp', ↓reduceIte]; rfl

theorem link_binding_spec (a b c : Bool) :
    dos_authority.attn.link_binding a b c = ok ((sBinding a b c).map concE) := by
  auth_unfold dos_authority.attn.link_binding
  cases a <;> cases b <;> cases c <;> simp only [sBinding] <;> auth_norm <;> rfl

theorem any_expired_spec : ∀ (now : Std.I64) (l : Lives),
    dos_authority.attn.any_expired now l = ok (sAnyExpired now.val (absLives l))
  | now, .Nil => by
    auth_unfold dos_authority.attn.any_expired; first | rfl | (simp [absLives, sAnyExpired]; done)
  | now, .Cons e ep tl => by
    have ih := any_expired_spec now tl
    auth_unfold dos_authority.attn.any_expired
    simp only [absLives, sAnyExpired]
    by_cases h : now >= e
    · have h' : e.val ≤ now.val := h
      simp only [eq_true h, eq_true h', ↓reduceIte]
    · have h' : ¬ e.val ≤ now.val := h
      simp only [eq_false h, eq_false h', ↓reduceIte]; exact ih

theorem any_stale_spec : ∀ (m : Std.U64) (l : Lives),
    dos_authority.attn.any_stale m l = ok (sAnyStale m.val (absLives l))
  | m, .Nil => by
    auth_unfold dos_authority.attn.any_stale; first | rfl | (simp [absLives, sAnyStale]; done)
  | m, .Cons e ep tl => by
    have ih := any_stale_spec m tl
    auth_unfold dos_authority.attn.any_stale
    simp only [absLives, sAnyStale]
    by_cases h : ep < m
    · have h' : ep.val < m.val := h
      simp only [eq_true h, eq_true h', ↓reduceIte]
    · have h' : ¬ ep.val < m.val := h
      simp only [eq_false h, eq_false h', ↓reduceIte]; exact ih

/-! ### What the extracted code guarantees, in `Authority.lean`'s terms -/

/-! ### What the extracted code guarantees, in `Authority.lean`'s terms -/

/-- `ok` is injective (whichever form the pinned Aeneas rev gives `Result`). -/
theorem ok_inj {α} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by
  have hs : WP.spec (ok a) (fun x => x = b) := by rw [h]; exact (WP.spec_ok b).mpr rfl
  exact (WP.spec_ok a).mp hs

theorem map_concE_none {o : Option AErr} (h : o.map concE = none) : o = none := by
  cases o with
  | none => rfl
  | some e => exact absurd h (by simp)

/-- A link as the shell holds it: the body the core reads, plus kid, subject and link. -/
structure RLink where
  body : Body
  kid : Nat
  subject : Nat
  link : Authority.Link

def linkF (l : RLink) : LinkF := ⟨absBody l.body, l.kid, l.subject, l.link⟩

/-- `attenuates_monotone` for the EXTRACTED `attenuation`: when it accepts a link, the child is
    no more permissive than the parent in rights, scope, expiry and epoch, and the parent holds
    DELEGATE. -/
theorem rust_attenuates_monotone (p c : RLink)
    (h : dos_authority.attn.attenuation p.body c.body = ok none) :
    Authority.Right.delegate ∈ (capOf (linkF p)).rights ∧
    (∀ r ∈ (capOf (linkF c)).rights, r ∈ (capOf (linkF p)).rights) ∧
    (∀ s ∈ (capOf (linkF c)).scope, ∃ q ∈ (capOf (linkF p)).scope, Authority.covers q s = true) ∧
    (capOf (linkF c)).expires ≤ (capOf (linkF p)).expires ∧
    (capOf (linkF p)).epoch ≤ (capOf (linkF c)).epoch := by
  rw [attenuation_spec] at h
  exact shell_attenuates_monotone (linkF p) (linkF c) (map_concE_none (ok_inj h))

/-- `verify_inner` step 3 as the shell runs it on the EXTRACTED functions: for each link after
    `p`, the comparisons are read faithfully and `link_binding` and `attenuation` both return
    `none`. -/
def RustLinks (env : Authority.Env) : RLink → List (RLink × Binding) → Prop
  | _, [] => True
  | p, (c, b) :: cs =>
    Faithful env (linkF p) (linkF c) b ∧
      dos_authority.attn.link_binding b.parentIsPrev b.issuerIsKid b.kidIsSubject = ok none ∧
      dos_authority.attn.attenuation p.body c.body = ok none ∧ RustLinks env c cs

theorem rust_links (env : Authority.Env) : ∀ (p : RLink) (cs : List (RLink × Binding)),
    RustLinks env p cs → ShellLinks env (linkF p) (cs.map (fun x => (linkF x.1, x.2)))
  | _, [], _ => trivial
  | p, (c, b) :: cs, ⟨hf, hb, ha, hr⟩ => by
    rw [link_binding_spec] at hb
    rw [attenuation_spec] at ha
    exact ⟨hf, map_concE_none (ok_inj hb), map_concE_none (ok_inj ha),
      rust_links env c cs hr⟩

/-- The links the extracted checks accept satisfy `Authority.linksOk`. -/
theorem rust_links_ok (env : Authority.Env) (p : RLink) (cs : List (RLink × Binding))
    (h : RustLinks env p cs) :
    Authority.linksOk env (capOf (linkF p)) (cs.map (fun x => capOf (linkF x.1))) = true := by
  have := shell_links_ok env (linkF p) _ (rust_links env p cs h)
  rwa [List.map_map] at this

def rleafOf : RLink → List (RLink × Binding) → RLink
  | r, [] => r
  | _, x :: xs => rleafOf x.1 xs

theorem linkF_rleafOf : ∀ (r : RLink) (xs : List (RLink × Binding)),
    linkF (rleafOf r xs) = leafOf (linkF r) (xs.map (fun x => (linkF x.1, x.2)))
  | _, [] => rfl
  | _, x :: xs => linkF_rleafOf x.1 xs

/-- `grants_within_root` for the EXTRACTED code: if the shell's structural checks hold, the
    extracted `link_binding`/`attenuation` accept every link, `any_expired` and `any_stale`
    return `false` on the chain's (expiry, epoch) list, nothing is revoked, and the extracted
    PDP checks `rights_subset` and `scope_covers` accept the request on the leaf, then every
    requested right is a root right, the resource is in the root's scope, and the root is
    unexpired. -/
theorem rust_grants_within_root (env : Authority.Env) (now : Std.I64) (minEpoch : Std.U64)
    (hmin : minEpoch.val = env.minEpoch) (root : RLink) (rest : List (RLink × Binding))
    (L : Lives) (hL : absLives L = lives (linkF root :: rest.map (fun x => linkF x.1)))
    (hlen : rest.length + 1 ≤ Authority.maxChainLen) (hroot : root.link = Authority.Link.root)
    (htrust : env.trustedRoot root.kid = true) (hlinks : RustLinks env root rest)
    (hexp : dos_authority.attn.any_expired now L = ok false)
    (hstale : dos_authority.attn.any_stale minEpoch L = ok false)
    (hrev : ∀ c ∈ root :: rest.map Prod.fst, env.revoked (env.capId (capOf (linkF c))) = false)
    (req : Rights) (res : Bytes)
    (hr : dos_authority.attn.rights_subset req (rleafOf root rest).body.rights = ok true)
    (hs : dos_authority.attn.scope_covers (rleafOf root rest).body.scope (.Exact res) = ok true)
    (x : Authority.Right) (hx : x ∈ absRights (absR req)) :
    x ∈ absRights (absR root.body.rights) ∧
      Authority.scopeCovers (absScope root.body.scope) (.exact (absB res)) = true ∧
      now.val < root.body.expires.val := by
  rw [any_expired_spec, hL] at hexp
  rw [any_stale_spec, hL, hmin] at hstale
  rw [rights_subset_spec] at hr
  rw [scope_covers_spec] at hs
  have hmap : (rest.map (fun x => (linkF x.1, x.2))).map Prod.fst = rest.map (fun x => linkF x.1) := by
    rw [List.map_map]; rfl
  have hacc : ShellAccepts env now.val (linkF root) (rest.map (fun x => (linkF x.1, x.2))) := by
    refine ⟨by rw [List.length_map]; exact hlen, hroot, htrust, rust_links env root rest hlinks,
      ?_, ?_, ?_⟩
    · rw [hmap]; exact ok_inj hexp
    · rw [hmap]; exact ok_inj hstale
    · intro c hc
      rw [hmap] at hc
      simp only [List.mem_cons, List.mem_map] at hc
      rcases hc with rfl | ⟨y, hy, rfl⟩
      · exact hrev _ (List.mem_cons_self ..)
      · exact hrev _ (List.mem_cons_of_mem _ (List.mem_map_of_mem hy))
  have hr' : sRightsSubset (absR req) (leafOf (linkF root) (rest.map (fun x => (linkF x.1, x.2)))).body.rights = true := by
    rw [← linkF_rleafOf]; exact ok_inj hr
  have hs' : sScopeCovers (leafOf (linkF root) (rest.map (fun x => (linkF x.1, x.2)))).body.scope (Authority.Res.exact (absB res)) = true := by
    rw [← linkF_rleafOf]; exact ok_inj hs
  exact shell_grants_within_root env now.val (linkF root) (rest.map (fun x => (linkF x.1, x.2))) hacc (absR req) (absB res) hr' hs' x hx

/-! ### Non-vacuity, on the extracted code -/

theorem witness_covers_pattern :
    dos_authority.attn.covers (.Pat (.Cons 7#u8 .Nil)) (.Exact (.Cons 7#u8 (.Cons 8#u8 .Nil)))
      = ok true := by
  rw [covers_spec]; rfl

theorem witness_binding_refuses_unbound :
    dos_authority.attn.link_binding false true true = ok (some .ParentMismatch) := by
  rw [link_binding_spec]; rfl

end AuthRefine
