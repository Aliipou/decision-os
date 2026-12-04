/-
Lean 4 model of capability attenuation and the delegation chain of crates/dos-authority
(design/authority.md, `chain.rs::verify_chain`, `chain.rs::check_attenuation`,
`cap.rs::covers`). Core Lean only. The definitions follow the Rust checks in the same
order; the list below says what the model leaves out.

Proved (names are the theorem names):
  * `attenuates_monotone`      a valid child is never more permissive than its parent in
                               rights, scope, expiry or epoch, and the parent holds DELEGATE;
  * `covers_trans`, `narrower_trans`  coverage and the whole narrowing relation are transitive;
  * `chain_narrower_root`, `chain_narrower_ancestor`  non-amplification by induction: along a
                               valid chain every link is narrower than the root and than every
                               ancestor;
  * `chain_delegate_on_parents`  every non-leaf link holds DELEGATE;
  * `grants_within_root`       what a chain grants is within the root's rights, scope, expiry;
  * `expired_chain_invalid`, `revoked_chain_invalid`, `revoked_prefix_invalid`,
    `stale_epoch_invalid`      the ways a single link kills the whole chain;
  * `empty_chain_invalid`, `empty_chain_grants_nothing`;
  * E16 (APS draft-04 section 4.2): `interval_narrows` (every link's validity interval
    `[notBefore, expires)` lies inside the root's), `chain_steps_monotone` (for every
    adjacent pair, `notBefore` is non-decreasing and `remaining` strictly decreasing),
    `attenuates_interval_depth` (the single step), `not_yet_valid_chain_invalid` (a link
    that has not started kills the chain), `depth_bounds_chain` (a valid chain has at most
    `root.remaining` delegated links, whatever `maxChainLen` is), `depth_exhausted_refused`;
    witnesses `witness_not_yet_valid_rejected`, `witness_not_before_lowered_rejected`,
    `witness_depth_not_decremented_rejected`, `witness_depth_exhausted_rejected`;
  * `owned_chain_within_domain`, `machine_anchor_refused`, `empty_domain_refused`,
    `unknown_anchor_refused`  OWNER-DOMAIN: with a human anchor and a non-empty domain, every
                               capability of a valid chain is inside the anchor's domain;
  * `witness_valid`, `witness_amplifying_rejected`, `witness_expired_rejected`: the model is
    not vacuous (a concrete chain verifies; concrete bad chains are refused); `witness_owned_*`
    do the same for `verifyOwned` and `grantsOwned`, one refused witness per owner guard.

Since E15 (owner decision 2026-12-02) Rust `verify_chain` is owned-only: it is modelled by
`verifyOwned` and Rust `BuiltinPdp::decide` by `grantsOwned`. `verify` and `grants` are kept,
with their theorems unchanged, as the chain checks without the owner check (step 2b); they
are no longer a Rust entry point, and every theorem about them lifts to the owned verifier
through `verifyOwned_verify` and `grantsOwned_grants`.

Assumed, not modelled: Ed25519 signatures (every link is taken as correctly signed by its
stated issuer), SHA-256 (the id of a capability is an arbitrary function `capId`; no
injectivity is needed), the key store and revocation source are honest (`Env`), time is a
caller-supplied integer. Not modelled: the wire format, set ordering and sizes of rights and
resources, the `cycle` check, per-link byte limits, actor equality in the PDP. Resources are
taken in parsed normal form (`exact s`, or `pat p` for `p*`); the Rust string function
`covers` is checked on real strings by the Kani harnesses in crates/dos-authority/src/cap.rs.
-/

namespace Authority

/-- Rights (sluicegate's bits; the names do not matter to the proofs). -/
inductive Right
  | delegate | execute | modelInvoke | network | policyModify | read | spawn | write
  deriving DecidableEq, Repr

/-- A resource item in normal form: an exact name or a prefix pattern `p*`. Characters are
    modelled as `Nat`. -/
inductive Res
  | exact (s : List Nat)
  | pat (p : List Nat)
  deriving DecidableEq, Repr

def isPrefix : List Nat → List Nat → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => decide (a = b) && isPrefix as bs

theorem isPrefix_trans : ∀ (a b c : List Nat),
    isPrefix a b = true → isPrefix b c = true → isPrefix a c = true
  | [], _, _, _, _ => rfl
  | _ :: _, [], _, h, _ => by simp [isPrefix] at h
  | _ :: _, _ :: _, [], _, h => by simp [isPrefix] at h
  | a :: as, b :: bs, c :: cs, h1, h2 => by
    simp only [isPrefix, Bool.and_eq_true, decide_eq_true_eq] at h1 h2 ⊢
    exact ⟨h1.1.trans h2.1, isPrefix_trans as bs cs h1.2 h2.2⟩

/-- Rust `cap.rs::covers`: an exact item covers only itself; a pattern `p*` covers every
    item (exact or pattern) that starts with `p`. -/
def covers : Res → Res → Bool
  | .exact a, .exact b => decide (a = b)
  | .exact _, .pat _ => false
  | .pat p, .exact s => isPrefix p s
  | .pat p, .pat q => isPrefix p q

theorem covers_trans (p q s : Res) :
    covers p q = true → covers q s = true → covers p s = true := by
  cases p <;> cases q <;> cases s <;> simp only [covers, decide_eq_true_eq] <;> intro h1 h2
  all_goals first
    | exact h1.trans h2
    | (exfalso; simp at h1; done)
    | (exfalso; simp at h2; done)
    | (subst h2; exact h1)
    | exact isPrefix_trans _ _ _ h1 h2

inductive Link
  | root
  | delegated (parent : Nat)
  deriving DecidableEq, Repr

/-- A capability body. `kid` is the issuer's key id, `subject` the holder's key id (a holder
    may delegate only if its key id is the subject). -/
structure Cap where
  kid : Nat
  subject : Nat
  scope : List Res
  rights : List Right
  expires : Int
  epoch : Nat
  link : Link
  /-- E16: start of the validity interval `[notBefore, expires)`. -/
  notBefore : Int
  /-- E16: delegation budget (Rust `u8`; the bound 255 is not needed by the proofs). -/
  remaining : Nat

/-- What the verifier gets from outside the request: capability ids (computed, SG-2), the
    trusted roots, the minimum epoch and the revocation set (SG-1). Assumed honest. -/
structure Env where
  capId : Cap → Nat
  trustedRoot : Nat → Bool
  minEpoch : Nat
  revoked : Nat → Bool

/-- `c` is no more permissive than `p`: rights, scope, expiry, epoch (Rust
    `check_attenuation` after the DELEGATE test). -/
def Narrower (c p : Cap) : Prop :=
  (∀ r ∈ c.rights, r ∈ p.rights) ∧
  (∀ s ∈ c.scope, ∃ q ∈ p.scope, covers q s = true) ∧
  c.expires ≤ p.expires ∧
  p.epoch ≤ c.epoch

instance (c p : Cap) : Decidable (Narrower c p) := by unfold Narrower; infer_instance

/-- Rust `chain.rs::depth_allows` and `depth_narrows` (E16): the parent has budget left and
    the child's budget is at most the parent's minus one. -/
def depthNarrows (child parent : Nat) : Bool :=
  decide (1 ≤ parent) && decide (child + 1 ≤ parent)

/-- Rust `check_attenuation`: the parent may delegate, the child narrows it, and (E16) the
    child starts no earlier (`not_before_narrows`) and the delegation budget strictly
    decreases (`depth_allows`, `depth_narrows`), checked in that order after the epoch. -/
def attenuates (p c : Cap) : Bool :=
  decide (Right.delegate ∈ p.rights) && decide (Narrower c p) &&
    decide (p.notBefore ≤ c.notBefore) && depthNarrows c.remaining p.remaining

theorem narrower_trans {a b c : Cap} (hab : Narrower a b) (hbc : Narrower b c) :
    Narrower a c := by
  obtain ⟨r1, s1, e1, p1⟩ := hab
  obtain ⟨r2, s2, e2, p2⟩ := hbc
  refine ⟨fun r h => r2 r (r1 r h), ?_, Int.le_trans e1 e2, Nat.le_trans p2 p1⟩
  intro s hs
  obtain ⟨q, hq, hqs⟩ := s1 s hs
  obtain ⟨t, ht, htq⟩ := s2 q hq
  exact ⟨t, ht, covers_trans t q s htq hqs⟩

/-- Attenuation is monotone: a valid child is never more permissive than its parent in
    rights, scope, expiry or epoch, and the parent holds DELEGATE. -/
theorem attenuates_monotone (p c : Cap) (h : attenuates p c = true) :
    Right.delegate ∈ p.rights ∧
    (∀ r ∈ c.rights, r ∈ p.rights) ∧
    (∀ s ∈ c.scope, ∃ q ∈ p.scope, covers q s = true) ∧
    c.expires ≤ p.expires ∧
    p.epoch ≤ c.epoch := by
  simp only [attenuates, depthNarrows, Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨⟨hd, r, s, e, ep⟩, _⟩, _⟩ := h
  exact ⟨hd, r, s, e, ep⟩

/-- E16 single step: a valid child starts no earlier than its parent, the parent has
    delegation budget left, and the child's budget is strictly below the parent's. -/
theorem attenuates_interval_depth (p c : Cap) (h : attenuates p c = true) :
    p.notBefore ≤ c.notBefore ∧ 1 ≤ p.remaining ∧ c.remaining < p.remaining := by
  simp only [attenuates, depthNarrows, Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨⟨_, nb⟩, h1, h2⟩ := h
  exact ⟨nb, h1, by omega⟩

/-- Rust `verify_chain` step 3 for the links after `p`: issuer key id is the parent's
    subject (AT-5.1), the parent field is the computed id of the previous link, and the
    attenuation checks hold. The signature check is assumed. -/
def linksOk (env : Env) : Cap → List Cap → Bool
  | _, [] => true
  | p, c :: cs =>
    decide (c.kid = p.subject) && decide (c.link = Link.delegated (env.capId p)) &&
      attenuates p c && linksOk env c cs

def maxChainLen : Nat := 16

/-- The checks of Rust `verify_chain` other than the owner check (step 2b), root first:
    length bound, a trusted root link, every delegated link (step 3), every link alive
    (`now < expires`, then E16 `notBefore ≤ now`, step 4), every link at or above the minimum
    epoch (step 5), no link revoked (step 6). The empty chain is refused. Since E15 the Rust
    verifier is `verifyOwned` below, which is this plus the owner check. -/
def verify (env : Env) (now : Int) : List Cap → Bool
  | [] => false
  | root :: rest =>
    decide ((root :: rest).length ≤ maxChainLen) &&
    decide (root.link = Link.root) && env.trustedRoot root.kid &&
    linksOk env root rest &&
    (root :: rest).all (fun c => decide (now < c.expires)) &&
    (root :: rest).all (fun c => decide (c.notBefore ≤ now)) &&
    (root :: rest).all (fun c => decide (env.minEpoch ≤ c.epoch)) &&
    !((root :: rest).any (fun c => env.revoked (env.capId c)))

def scopeCovers (sc : List Res) (x : Res) : Bool :=
  decide (∃ q ∈ sc, covers q x = true)

/-- `BuiltinPdp::decide` after the chain check, with the chain checks of `verify` only: the
    chain is valid, and the leaf holds the right and covers the exact resource. (Actor
    equality is not modelled.) Since E15 Rust `decide` is `grantsOwned` below. -/
def grants (env : Env) (now : Int) (chain : List Cap) (right : Right) (res : List Nat) : Bool :=
  verify env now chain &&
  match chain.getLast? with
  | none => false
  | some leaf => decide (right ∈ leaf.rights) && scopeCovers leaf.scope (Res.exact res)

/-! ### Non-amplification -/

theorem linksOk_narrower (env : Env) :
    ∀ (p : Cap) (cs : List Cap), linksOk env p cs = true → ∀ c ∈ cs, Narrower c p
  | _, [] => by intro _ c hc; simp at hc
  | p, c :: cs => by
    intro h x hx
    simp only [linksOk, Bool.and_eq_true] at h
    obtain ⟨⟨_, ha⟩, hrest⟩ := h
    have hn : Narrower c p := by
      have := attenuates_monotone p c ha
      exact ⟨this.2.1, this.2.2.1, this.2.2.2.1, this.2.2.2.2⟩
    cases List.mem_cons.mp hx with
    | inl hxc => rw [hxc]; exact hn
    | inr hxs => exact narrower_trans (linksOk_narrower env c cs hrest x hxs) hn

theorem linksOk_delegate (env : Env) (p : Cap) (cs : List Cap)
    (h : linksOk env p cs = true) (hne : cs ≠ []) : Right.delegate ∈ p.rights := by
  cases cs with
  | nil => exact absurd rfl hne
  | cons c cs =>
    simp only [linksOk, Bool.and_eq_true] at h
    exact (attenuates_monotone p c h.1.2).1

/-- The tail of a valid link sequence is a valid link sequence. -/
theorem linksOk_append (env : Env) :
    ∀ (xs : List Cap) (p y : Cap) (ys : List Cap),
      linksOk env p (xs ++ y :: ys) = true → linksOk env y ys = true
  | [], p, y, ys, h => by
    simp only [List.nil_append, linksOk, Bool.and_eq_true] at h; exact h.2
  | x :: xs, p, y, ys, h => by
    simp only [List.cons_append, linksOk, Bool.and_eq_true] at h
    exact linksOk_append env xs x y ys h.2

/-- Everything a successful `verify` establishes. -/
theorem verify_parts (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (h : verify env now (root :: rest) = true) :
    root.link = Link.root ∧ linksOk env root rest = true ∧
    (∀ x ∈ root :: rest, now < x.expires) ∧ (∀ x ∈ root :: rest, env.minEpoch ≤ x.epoch) ∧
    (∀ x ∈ root :: rest, env.revoked (env.capId x) = false) := by
  simp only [verify, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true,
    List.any_eq_false, decide_eq_true_eq] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨_, hl⟩, _⟩, hk⟩, ha⟩, _⟩, he⟩, hr⟩ := h
  exact ⟨hl, hk, ha, he, fun x hx => by simpa using hr x hx⟩

/-- E16: every link of a verified chain has started (`notBefore ≤ now`). -/
theorem verify_started (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (h : verify env now (root :: rest) = true) : ∀ x ∈ root :: rest, x.notBefore ≤ now := by
  simp only [verify, Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true,
    List.any_eq_false, decide_eq_true_eq] at h
  exact h.1.1.2

/-- Non-amplification (root form): along a valid chain every link is narrower than the root. -/
theorem chain_narrower_root (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (h : verify env now (root :: rest) = true) : ∀ c ∈ rest, Narrower c root :=
  linksOk_narrower env root rest (verify_parts env now root rest h).2.1

/-- Non-amplification (ancestor form): in a valid chain, every later link is narrower than
    every earlier one. -/
theorem chain_narrower_ancestor (env : Env) (now : Int) (chain : List Cap)
    (h : verify env now chain = true)
    (pre : List Cap) (a : Cap) (mid : List Cap) (hc : chain = pre ++ a :: mid) :
    ∀ c ∈ mid, Narrower c a := by
  cases chain with
  | nil => simp [verify] at h
  | cons root rest =>
    have hl := (verify_parts env now root rest h).2.1
    cases pre with
    | nil =>
      simp only [List.nil_append, List.cons.injEq] at hc
      obtain ⟨rfl, rfl⟩ := hc
      exact linksOk_narrower env _ _ hl
    | cons p ps =>
      simp only [List.cons_append, List.cons.injEq] at hc
      obtain ⟨_, hrest⟩ := hc
      rw [hrest] at hl
      exact linksOk_narrower env a mid (linksOk_append env ps root a mid hl)

/-- Every non-leaf link holds DELEGATE (here: the root, when it has a child). -/
theorem chain_delegate_on_parents (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (h : verify env now (root :: rest) = true) (hne : rest ≠ []) :
    Right.delegate ∈ root.rights := by
  exact linksOk_delegate env root rest (verify_parts env now root rest h).2.1 hne


theorem last_cons_mem (root : Cap) (rest : List Cap) (leaf : Cap)
    (h : (root :: rest).getLast? = some leaf) : leaf = root ∨ leaf ∈ rest := by
  cases rest with
  | nil => simp at h; exact Or.inl h.symm
  | cons x xs =>
    right
    rw [List.getLast?_cons_cons] at h
    exact List.mem_of_getLast? h

/-- What a valid chain grants is within the root's authority: the right is a root right, the
    resource is covered by the root's scope, and the root is unexpired. -/
theorem grants_within_root (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (r : Right) (res : List Nat) (h : grants env now (root :: rest) r res = true) :
    r ∈ root.rights ∧ scopeCovers root.scope (Res.exact res) = true ∧ now < root.expires := by
  simp only [grants, Bool.and_eq_true] at h
  obtain ⟨hv, hl⟩ := h
  have hn := chain_narrower_root env now root rest hv
  have halive : now < root.expires :=
    (verify_parts env now root rest hv).2.2.1 root (List.mem_cons_self ..)
  cases hg : (root :: rest).getLast? with
  | none => rw [hg] at hl; simp at hl
  | some leaf =>
    rw [hg] at hl
    simp only [Bool.and_eq_true] at hl
    have hr1 : r ∈ leaf.rights := of_decide_eq_true hl.1
    have hs1 : ∃ q ∈ leaf.scope, covers q (Res.exact res) = true := of_decide_eq_true hl.2
    refine ⟨?_, ?_, halive⟩
    · cases last_cons_mem root rest leaf hg with
      | inl e => subst e; exact hr1
      | inr m => exact (hn leaf m).1 r hr1
    · simp only [scopeCovers, decide_eq_true_eq]
      cases last_cons_mem root rest leaf hg with
      | inl e => subst e; exact hs1
      | inr m =>
        obtain ⟨q, hq, hqc⟩ := hs1
        obtain ⟨t, ht, htq⟩ := (hn leaf m).2.1 q hq
        exact ⟨t, ht, covers_trans t q _ htq hqc⟩

/-! ### Invalidity -/

/-- A link at or past its expiry (any link, not only the leaf) makes the chain invalid. -/
theorem expired_chain_invalid (env : Env) (now : Int) (chain : List Cap) (c : Cap)
    (hc : c ∈ chain) (hexp : c.expires ≤ now) : verify env now chain = false := by
  cases chain with
  | nil => rfl
  | cons root rest =>
    cases hv : verify env now (root :: rest)
    · rfl
    · exact absurd ((verify_parts env now root rest hv).2.2.1 c hc) (Int.not_lt.mpr hexp)

/-- A revoked link makes the chain invalid; so does a revoked ancestor of the leaf. -/
theorem revoked_chain_invalid (env : Env) (now : Int) (chain : List Cap) (c : Cap)
    (hc : c ∈ chain) (hrev : env.revoked (env.capId c) = true) :
    verify env now chain = false := by
  cases chain with
  | nil => rfl
  | cons root rest =>
    cases hv : verify env now (root :: rest)
    · rfl
    · have := (verify_parts env now root rest hv).2.2.2.2 c hc
      rw [hrev] at this; exact absurd this (by simp)

/-- Revoking any ancestor kills every chain that extends it. -/
theorem revoked_prefix_invalid (env : Env) (now : Int) (pre suf : List Cap) (c : Cap)
    (hc : c ∈ pre) (hrev : env.revoked (env.capId c) = true) :
    verify env now (pre ++ suf) = false :=
  revoked_chain_invalid env now _ c (List.mem_append_left _ hc) hrev

theorem stale_epoch_invalid (env : Env) (now : Int) (chain : List Cap) (c : Cap)
    (hc : c ∈ chain) (hs : c.epoch < env.minEpoch) : verify env now chain = false := by
  cases chain with
  | nil => rfl
  | cons root rest =>
    cases hv : verify env now (root :: rest)
    · rfl
    · exact absurd ((verify_parts env now root rest hv).2.2.2.1 c hc) (Nat.not_le.mpr hs)

theorem empty_chain_invalid (env : Env) (now : Int) : verify env now [] = false := rfl

theorem empty_chain_grants_nothing (env : Env) (now : Int) (r : Right) (res : List Nat) :
    grants env now [] r res = false := rfl

/-! ### E16: validity interval and delegation budget (APS draft-04 section 4.2) -/

/-- Along a valid link sequence every adjacent pair (parent `l[i]`, child `l[i+1]`) has a
    non-decreasing start and a strictly decreasing delegation budget. -/
theorem linksOk_steps (env : Env) :
    ∀ (p : Cap) (cs : List Cap), linksOk env p cs = true →
      ∀ (i : Nat) (hi : i + 1 < (p :: cs).length),
        (p :: cs)[i].notBefore ≤ (p :: cs)[i + 1].notBefore ∧
        (p :: cs)[i + 1].remaining < (p :: cs)[i].remaining
  | _, [], _, i, hi => by simp at hi
  | p, c :: cs, h, i, hi => by
    simp only [linksOk, Bool.and_eq_true] at h
    obtain ⟨⟨_, ha⟩, hrest⟩ := h
    cases i with
    | zero =>
      obtain ⟨nb, _, d⟩ := attenuates_interval_depth p c ha
      exact ⟨nb, d⟩
    | succ j =>
      have hj : j + 1 < (c :: cs).length := by simp only [List.length_cons] at hi ⊢; omega
      exact linksOk_steps env c cs hrest j hj

/-- E16 monotonicity along a valid chain (root first): for every adjacent pair, the child's
    `notBefore` is at least its parent's and the child's `remaining` is strictly below its
    parent's. -/
theorem chain_steps_monotone (env : Env) (now : Int) (chain : List Cap)
    (h : verify env now chain = true) :
    ∀ (i : Nat) (hi : i + 1 < chain.length),
      chain[i].notBefore ≤ chain[i + 1].notBefore ∧ chain[i + 1].remaining < chain[i].remaining := by
  cases chain with
  | nil => intro i hi; simp at hi
  | cons root rest => exact linksOk_steps env root rest (verify_parts env now root rest h).2.1

/-- Every link after `p` in a valid link sequence starts no earlier than `p`. -/
theorem linksOk_notBefore (env : Env) :
    ∀ (p : Cap) (cs : List Cap), linksOk env p cs = true → ∀ c ∈ cs, p.notBefore ≤ c.notBefore
  | _, [] => by intro _ c hc; simp at hc
  | p, c :: cs => by
    intro h x hx
    simp only [linksOk, Bool.and_eq_true] at h
    obtain ⟨⟨_, ha⟩, hrest⟩ := h
    have hn := (attenuates_interval_depth p c ha).1
    cases List.mem_cons.mp hx with
    | inl hxc => rw [hxc]; exact hn
    | inr hxs => exact Int.le_trans hn (linksOk_notBefore env c cs hrest x hxs)

/-- E16 interval: along a valid chain every link's validity interval lies inside the root's
    (it starts no earlier and ends no later), so a live link implies a live root. Rust
    `not_before_narrows` and `expiry_narrows`. -/
theorem interval_narrows (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (h : verify env now (root :: rest) = true) :
    ∀ c ∈ rest, root.notBefore ≤ c.notBefore ∧ c.expires ≤ root.expires := by
  intro c hc
  obtain ⟨_, _, he, _⟩ := chain_narrower_root env now root rest h c hc
  exact ⟨linksOk_notBefore env root rest (verify_parts env now root rest h).2.1 c hc, he⟩

/-- A link that has not started yet (any link, not only the leaf) makes the chain invalid. -/
theorem not_yet_valid_chain_invalid (env : Env) (now : Int) (chain : List Cap) (c : Cap)
    (hc : c ∈ chain) (hnb : now < c.notBefore) : verify env now chain = false := by
  cases chain with
  | nil => rfl
  | cons root rest =>
    cases hv : verify env now (root :: rest)
    · rfl
    · exact absurd (verify_started env now root rest hv c hc) (Int.not_le.mpr hnb)

theorem linksOk_depth (env : Env) :
    ∀ (p : Cap) (cs : List Cap), linksOk env p cs = true → cs.length ≤ p.remaining
  | _, [], _ => Nat.zero_le _
  | p, c :: cs, h => by
    simp only [linksOk, Bool.and_eq_true] at h
    obtain ⟨⟨_, ha⟩, hrest⟩ := h
    have hd := (attenuates_interval_depth p c ha).2.2
    have ih := linksOk_depth env c cs hrest
    simp only [List.length_cons]
    omega

/-- E16 depth: the root's budget bounds the chain. A valid chain whose root has
    `remaining = r` has at most `r` delegated links, independently of `maxChainLen`. -/
theorem depth_bounds_chain (env : Env) (now : Int) (root : Cap) (rest : List Cap)
    (h : verify env now (root :: rest) = true) : rest.length ≤ root.remaining :=
  linksOk_depth env root rest (verify_parts env now root rest h).2.1

/-- A root with no budget left cannot have any delegated link. -/
theorem depth_exhausted_refused (env : Env) (now : Int) (root c : Cap) (rest : List Cap)
    (h0 : root.remaining = 0) : verify env now (root :: c :: rest) = false := by
  cases hv : verify env now (root :: c :: rest)
  · rfl
  · have := depth_bounds_chain env now root (c :: rest) hv
    simp only [List.length_cons, h0] at this
    omega

/-! ### Non-vacuity -/

def wEnv : Env := ⟨fun c => c.subject + 100, fun k => k == 1, 0, fun _ => false⟩

def wRoot : Cap :=
  ⟨1, 2, [Res.pat [7]], [Right.delegate, Right.read, Right.write], 1000, 0, Link.root, 0, 2⟩
def wChild : Cap :=
  ⟨2, 3, [Res.pat [7, 8]], [Right.read], 900, 1, Link.delegated 102, 5, 1⟩

theorem witness_valid : verify wEnv 10 [wRoot, wChild] = true := by decide

theorem witness_grants : grants wEnv 10 [wRoot, wChild] Right.read [7, 8, 9] = true := by decide

/-- A child that widens rights is refused. -/
theorem witness_amplifying_rejected :
    verify wEnv 10 [wRoot, { wChild with rights := [Right.read, Right.execute] }] = false := by
  decide

/-- The same chain after the child expired is refused. -/
theorem witness_expired_rejected : verify wEnv 900 [wRoot, wChild] = false := by decide

/-- E16: the same chain before the child started is refused. -/
theorem witness_not_yet_valid_rejected : verify wEnv 4 [wRoot, wChild] = false := by decide

/-- E16: a child that starts before its parent is refused. -/
theorem witness_not_before_lowered_rejected :
    verify wEnv 10 [{ wRoot with notBefore := 6 }, wChild] = false := by decide

/-- E16: a child whose budget is not below its parent's is refused, and so is any child
    of a root with no budget. -/
theorem witness_depth_not_decremented_rejected :
    verify wEnv 10 [wRoot, { wChild with remaining := 2 }] = false := by decide

theorem witness_depth_exhausted_rejected :
    verify wEnv 10 [{ wRoot with remaining := 0 }, { wChild with remaining := 0 }] = false := by
  decide


/-! ### OWNER-DOMAIN (design/owner-domain.md; Rust `verify_chain`, owned-only since E15) -/

/-- A trust anchor: whether its owner is a human, and the resource domain it owns. -/
structure Anchor where
  human : Bool
  domain : List Res

/-- Rust `anchor.rs::check_owner` (step 2b of `verify_chain`): the anchor is human, its
    domain is non-empty, and every root resource is covered by the domain. -/
def domainOk (a : Anchor) (root : Cap) : Bool :=
  a.human && decide (a.domain ≠ []) && root.scope.all (fun s => scopeCovers a.domain s)

/-- Rust `verify_chain` (owned-only since E15): `verify` plus the owner check on the root's
    anchor (an unknown anchor refuses). -/
def verifyOwned (env : Env) (anchor : Nat → Option Anchor) (now : Int) : List Cap → Bool
  | [] => false
  | root :: rest =>
    verify env now (root :: rest) &&
    match anchor root.kid with
    | none => false
    | some a => domainOk a root

/-- Every capability of an owned chain is inside the anchor's domain, and the anchor is a
    human with a non-empty domain. -/
theorem owned_chain_within_domain (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (h : verifyOwned env anchor now (root :: rest) = true) :
    ∃ a, anchor root.kid = some a ∧ a.human = true ∧ a.domain ≠ [] ∧
      ∀ c ∈ root :: rest, ∀ s ∈ c.scope, scopeCovers a.domain s = true := by
  simp only [verifyOwned, Bool.and_eq_true] at h
  obtain ⟨hv, hd⟩ := h
  cases ha : anchor root.kid with
  | none => rw [ha] at hd; simp at hd
  | some a =>
    rw [ha] at hd
    simp only [domainOk, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hd
    obtain ⟨⟨hh, hne⟩, hroot⟩ := hd
    refine ⟨a, rfl, hh, hne, ?_⟩
    intro c hc s hs
    cases List.mem_cons.mp hc with
    | inl hcr => subst hcr; exact hroot s hs
    | inr hcs =>
      obtain ⟨_, hsc, _, _⟩ := chain_narrower_root env now root rest hv c hcs
      obtain ⟨q, hq, hqs⟩ := hsc s hs
      have hdq : ∃ d ∈ a.domain, covers d q = true := of_decide_eq_true (hroot q hq)
      obtain ⟨d, hd, hdq⟩ := hdq
      exact decide_eq_true ⟨d, hd, covers_trans d q s hdq hqs⟩

/-- A machine anchor never owns a chain. -/
theorem machine_anchor_refused (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (a : Anchor) (ha : anchor root.kid = some a)
    (hm : a.human = false) : verifyOwned env anchor now (root :: rest) = false := by
  simp [verifyOwned, ha, domainOk, hm]

/-- An anchor with an empty domain owns nothing. -/
theorem empty_domain_refused (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (a : Anchor) (ha : anchor root.kid = some a)
    (he : a.domain = []) : verifyOwned env anchor now (root :: rest) = false := by
  simp [verifyOwned, ha, domainOk, he]

/-- An unknown anchor owns nothing. -/
theorem unknown_anchor_refused (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (ha : anchor root.kid = none) :
    verifyOwned env anchor now (root :: rest) = false := by
  simp [verifyOwned, ha]

/-! ### E15: the owned verifier is the Rust verifier -/

/-- Rust `BuiltinPdp::decide` after the chain check (E15): the chain verifies owned, and the
    leaf holds the right and covers the exact resource. (Actor equality is not modelled.) -/
def grantsOwned (env : Env) (anchor : Nat → Option Anchor) (now : Int) (chain : List Cap)
    (right : Right) (res : List Nat) : Bool :=
  verifyOwned env anchor now chain &&
  match chain.getLast? with
  | none => false
  | some leaf => decide (right ∈ leaf.rights) && scopeCovers leaf.scope (Res.exact res)

/-- The owned verifier implies every chain check. -/
theorem verifyOwned_verify (env : Env) (anchor : Nat → Option Anchor) (now : Int) :
    ∀ (chain : List Cap), verifyOwned env anchor now chain = true → verify env now chain = true
  | [], h => by simp [verifyOwned] at h
  | root :: rest, h => by
    simp only [verifyOwned, Bool.and_eq_true] at h
    exact h.1

/-- Every refusal of the chain checks is a refusal of the owned verifier. -/
theorem verifyOwned_of_verify_false (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (chain : List Cap) (h : verify env now chain = false) :
    verifyOwned env anchor now chain = false := by
  cases hv : verifyOwned env anchor now chain
  · rfl
  · rw [verifyOwned_verify env anchor now chain hv] at h; exact absurd h (by simp)

/-- What the owned PDP grants, the unowned chain checks also grant. -/
theorem grantsOwned_grants (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (chain : List Cap) (r : Right) (res : List Nat)
    (h : grantsOwned env anchor now chain r res = true) : grants env now chain r res = true := by
  simp only [grantsOwned, Bool.and_eq_true] at h
  simp only [grants, Bool.and_eq_true]
  exact ⟨verifyOwned_verify env anchor now chain h.1, h.2⟩

/-- What the owned PDP grants is within the root's authority. -/
theorem grantsOwned_within_root (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (r : Right) (res : List Nat)
    (h : grantsOwned env anchor now (root :: rest) r res = true) :
    r ∈ root.rights ∧ scopeCovers root.scope (Res.exact res) = true ∧ now < root.expires :=
  grants_within_root env now root rest r res
    (grantsOwned_grants env anchor now (root :: rest) r res h)

/-- What the owned PDP grants is inside the root anchor's domain, and that anchor is a
    human with a non-empty domain. -/
theorem grants_within_domain (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (r : Right) (res : List Nat)
    (h : grantsOwned env anchor now (root :: rest) r res = true) :
    ∃ a, anchor root.kid = some a ∧ a.human = true ∧ a.domain ≠ [] ∧
      scopeCovers a.domain (Res.exact res) = true := by
  have hv : verifyOwned env anchor now (root :: rest) = true := by
    simp only [grantsOwned, Bool.and_eq_true] at h
    exact h.1
  obtain ⟨a, ha, hh, hne, hall⟩ := owned_chain_within_domain env anchor now root rest hv
  have hroot := (grantsOwned_within_root env anchor now root rest r res h).2.1
  obtain ⟨q, hq, hqc⟩ : ∃ q ∈ root.scope, covers q (Res.exact res) = true :=
    of_decide_eq_true hroot
  obtain ⟨d, hd, hdq⟩ : ∃ d ∈ a.domain, covers d q = true :=
    of_decide_eq_true (hall root (List.mem_cons_self ..) q hq)
  exact ⟨a, ha, hh, hne, decide_eq_true ⟨d, hd, covers_trans d q _ hdq hqc⟩⟩

/-- A root resource the anchor's domain does not cover refuses the whole chain. -/
theorem root_outside_domain_refused (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (root : Cap) (rest : List Cap) (a : Anchor) (ha : anchor root.kid = some a)
    (s : Res) (hs : s ∈ root.scope) (hout : scopeCovers a.domain s = false) :
    verifyOwned env anchor now (root :: rest) = false := by
  cases hv : verifyOwned env anchor now (root :: rest)
  · rfl
  · obtain ⟨b, hb, _, _, hall⟩ := owned_chain_within_domain env anchor now root rest hv
    rw [ha] at hb
    cases hb
    rw [hall root (List.mem_cons_self ..) s hs] at hout
    exact absurd hout (by simp)

theorem empty_chain_owned_invalid (env : Env) (anchor : Nat → Option Anchor) (now : Int) :
    verifyOwned env anchor now [] = false := rfl

theorem empty_chain_grantsOwned_nothing (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (r : Right) (res : List Nat) : grantsOwned env anchor now [] r res = false := rfl

theorem expired_owned_invalid (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (chain : List Cap) (c : Cap) (hc : c ∈ chain) (hexp : c.expires ≤ now) :
    verifyOwned env anchor now chain = false :=
  verifyOwned_of_verify_false env anchor now chain (expired_chain_invalid env now chain c hc hexp)

theorem revoked_owned_invalid (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (chain : List Cap) (c : Cap) (hc : c ∈ chain) (hrev : env.revoked (env.capId c) = true) :
    verifyOwned env anchor now chain = false :=
  verifyOwned_of_verify_false env anchor now chain (revoked_chain_invalid env now chain c hc hrev)

theorem stale_epoch_owned_invalid (env : Env) (anchor : Nat → Option Anchor) (now : Int)
    (chain : List Cap) (c : Cap) (hc : c ∈ chain) (hs : c.epoch < env.minEpoch) :
    verifyOwned env anchor now chain = false :=
  verifyOwned_of_verify_false env anchor now chain (stale_epoch_invalid env now chain c hc hs)

/-! ### Non-vacuity of the owned verifier -/

/-- Key 1 is the anchor of an owner of `7*`, human or not. -/
def wAnchorAs (human : Bool) (domain : List Res) : Nat → Option Anchor :=
  fun k => if k == 1 then some ⟨human, domain⟩ else none

theorem witness_owned_valid :
    verifyOwned wEnv (wAnchorAs true [Res.pat [7]]) 10 [wRoot, wChild] = true := by decide

theorem witness_owned_grants :
    grantsOwned wEnv (wAnchorAs true [Res.pat [7]]) 10 [wRoot, wChild] Right.read [7, 8, 9] =
      true := by decide

theorem witness_owned_amplifying_rejected :
    verifyOwned wEnv (wAnchorAs true [Res.pat [7]]) 10
      [wRoot, { wChild with rights := [Right.read, Right.execute] }] = false := by decide

/-- Guard: human anchor. -/
theorem witness_owned_machine_rejected :
    verifyOwned wEnv (wAnchorAs false [Res.pat [7]]) 10 [wRoot, wChild] = false := by decide

/-- Guard: domain coverage (the root `7*` is wider than the domain `7 8*`). -/
theorem witness_owned_outside_domain_rejected :
    verifyOwned wEnv (wAnchorAs true [Res.pat [7, 8]]) 10 [wRoot, wChild] = false := by decide

/-- Guard: non-empty domain. -/
theorem witness_owned_empty_domain_rejected :
    verifyOwned wEnv (wAnchorAs true []) 10 [wRoot, wChild] = false := by decide

/-- Guard: known anchor (the chain checks pass, the anchor is unknown). -/
theorem witness_owned_unknown_anchor_rejected :
    verifyOwned wEnv (fun _ => none) 10 [wRoot, wChild] = false := by decide

end Authority
