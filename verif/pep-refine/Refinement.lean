-- F3-PEP (design/refine-pep.md): the Aeneas translation of the SHIPPED crates/dos-pep/src/gate.rs
-- refines the PEP model formal/pep/Pep.lean.
--
-- Chain of the argument:
--   (1) `admit_eq` (here, about the extracted code): `gate.admit`, run against the model world
--       `ports`, returns exactly `PepTable.table` (the refusal table, rows 15 to 25), never
--       panics, never diverges.
--   (2) PepTable.lean (pure Lean, also checked locally): `table` IS the Pep model, both
--       directions: `table_grant_iff`, `table_spent_pre`, `table_spent_refused`,
--       `table_store_down`, `table_held_refuses`, `table_keeps_held`, `table_grant_permitting`.
--   (3) The corollaries below restate (2) directly over the extracted `gate.admit`.
--
-- No hypotheses on the code. The world's revocation and audit answers are arbitrary (the theorems
-- quantify over every world); its spent store is the model's (`Pep.trySpend`, or down, or
-- rejecting the id). Loops: `fold_evaluators` by `loop.spec_decr_nat` (measure `len - i`).
import DosPep.Funs
import PepTable

open Aeneas Aeneas.Std Result

namespace dos_pep.refine
open dos_pep

abbrev RV := dos_core.verdict.Verdict

/-! ## Abstraction -/

def absV : RV → Pep.Verdict
  | .Allow => .allow
  | .Limit => .limit
  | .Contain => .contain
  | .Defer => .defer
  | .Deny => .deny

def toV : Pep.Verdict → RV
  | .allow => .Allow
  | .limit => .Limit
  | .contain => .Contain
  | .defer => .Defer
  | .deny => .Deny

@[simp] theorem absV_toV (v : Pep.Verdict) : absV (toV v) = v := by cases v <;> rfl
@[simp] theorem toV_absV (v : RV) : toV (absV v) = v := by cases v <;> rfl

/-- The refusal codes of rows 15 to 25, as the extracted `dos_pep.code.Code`. -/
def K : PepTable.Codes code.Code :=
  ⟨.VerdictDefer, .VerdictDeny, .NotYetValid, .Expired, .RevocationUnavailable, .Revoked,
   .StaleEpoch, .ContainNotAllowed, .LimitWithoutPayload, .AuditUnavailable, .AlreadySpent,
   .BadTokenId, .SpentStoreUnavailable⟩

/-- Reducible, so that the table's `decide` instances at `(absF f).signed` match the code's at
    `absV f.signed` when instances are compared (they are, at instances transparency). -/
abbrev absF (f : gate.Facts) : PepTable.Facts code.Code :=
  { signed := absV f.signed, token := f.token, issuedAt := f.issued_at.val,
    expiresAt := f.expires_at.map (fun e => e.val), capability := f.capability,
    epoch := f.epoch.val, containOk := f.contain_ok, hasTransformed := f.has_transformed,
    payload := f.payload }

abbrev W := PepTable.World U64

/-- The model world as an instance of the extracted trait `gate.Ports`. -/
def ports : gate.Ports W where
  any_revoked := fun w => ok (w.revoked, { w with log := w.log ++ [.revoked] })
  min_epoch := fun w => ok (w.minEpoch, { w with log := w.log ++ [.minEpoch] })
  intent := fun w v => ok (w.auditUp, { w with log := w.log ++ [.intent (absV v)] })
  try_spend := fun w e => ok ((match w.store with
      | .up => if (Pep.trySpend w.spent w.id e.val).2 then core.result.Result.Ok dos_core.store.Spend.First
               else core.result.Result.Ok dos_core.store.Spend.AlreadySpent
      | .down => core.result.Result.Err dos_core.store.StoreError.Unavailable
      | .invalid => core.result.Result.Err dos_core.store.StoreError.InvalidInput),
    PepTable.spendWorld w e.val)

def out : Except code.Code Pep.Verdict × W → core.result.Result RV code.Code × W
  | (.ok v, w) => (.Ok (toV v), w)
  | (.error c, w) => (.Err c, w)

/-! ## Helpers -/

/-- Total correctness gives the equation form. -/
theorem eq_ok_of_spec {α} {m : Result α} {p : α → Prop} (h : WP.spec m p) : ∃ v, m = ok v ∧ p v := by
  cases hm : m.match with
  | ok a =>
    have h' := Result.match.isOk.mp hm
    subst h'
    exact ⟨a, rfl, (WP.spec_ok a).mp h⟩
  | vis e k =>
    have h' := Result.match.isVis.mp hm
    subst h'
    simp at h
  | div =>
    have h' := Result.match.isDiv.mp hm
    subst h'
    simp at h

/-! ## The verdict lattice -/

theorem meet_eq (a b : RV) : gate.meet a b = ok (toV (Pep.meet (absV a) (absV b))) := by
  cases a <;> cases b <;> simp [gate.meet, Pep.meet, Pep.rank, absV, toV]

theorem permits_eq (v : RV) : gate.permits v = ok (Pep.permitting (absV v)) := by
  cases v <;> simp [gate.permits, Pep.permitting, absV]

theorem is_limit_eq (v : RV) : gate.is_limit v = ok (decide (absV v = .limit)) := by
  cases v <;> simp [gate.is_limit, absV]

theorem is_contain_eq (v : RV) : gate.is_contain v = ok (decide (absV v = .contain)) := by
  cases v <;> simp [gate.is_contain, absV]

theorem is_defer_eq (v : RV) : gate.is_defer v = ok (decide (absV v = .defer)) := by
  cases v <;> simp [gate.is_defer, absV]

theorem clock_max_eq (high now : Std.I64) :
    gate.clock_max high now = ok (if now ≤ high then high else now) := by
  unfold gate.clock_max
  by_cases h : now ≤ high
  · simp [h, show high ≥ now from h]
  · simp [h, show ¬ high ≥ now from h]

/-- The PEP clock is the model's `max` (`Pep.step`'s `max st.clock n`). -/
theorem clock_max_val (high now : Std.I64) :
    ∃ t, gate.clock_max high now = ok t ∧ t.val = max high.val now.val := by
  rw [clock_max_eq]
  by_cases h : now ≤ high
  · refine ⟨high, by simp [h], ?_⟩
    have : now.val ≤ high.val := h
    omega
  · refine ⟨now, by simp [h], ?_⟩
    have : ¬ now.val ≤ high.val := h
    omega

/-! ## The evaluator fold (the only loop) -/

def foldModel (acc : Pep.Verdict) (lim : Bool) (l : List Pep.Verdict) : Pep.Verdict × Bool :=
  (l.foldl Pep.meet acc, lim || PepTable.anyLimit l)

theorem foldModel_cons (acc : Pep.Verdict) (lim : Bool) (e : Pep.Verdict) (l : List Pep.Verdict) :
    foldModel acc lim (e :: l) = foldModel (Pep.meet acc e) (lim || decide (e = .limit)) l := by
  simp [foldModel, PepTable.anyLimit, Bool.or_assoc]

theorem fold_evaluators_spec (a : RV) (evs : Slice RV) :
    WP.spec (gate.fold_evaluators a evs) (fun r =>
      (absV r.1, r.2) = foldModel (absV a) false (evs.val.map absV)) := by
  unfold gate.fold_evaluators gate.fold_evaluators_loop
  apply loop.spec_decr_nat (measure := fun (x : RV × Bool × Std.Usize) => evs.length - x.2.2.val)
    (inv := fun x => x.2.2.val ≤ evs.length ∧
      foldModel (absV x.1) x.2.1 ((evs.val.drop x.2.2.val).map absV) =
        foldModel (absV a) false (evs.val.map absV))
  · rintro ⟨acc, lim, i⟩ ⟨hle, hinv⟩
    try dsimp only
    unfold gate.fold_evaluators_loop.body
    try dsimp only
    by_cases hlt : i.val < evs.length
    · have hc : i < Slice.len evs := by
        show i.val < (Slice.len evs).val
        rw [Slice.len_val]; exact hlt
      rw [if_pos hc]
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec evs i hlt)
      obtain ⟨i2, hi2, hi2v⟩ := eq_ok_of_spec (Usize.add_spec (x := i) (y := 1#usize) (by scalar_tac))
      have hdrop : evs.val.drop i.val = evs.val[i.val] :: evs.val.drop (i.val + 1) :=
        List.drop_eq_getElem_cons hlt
      have hxe : x = evs.val[i.val] := hxv
      rw [hx]
      simp only [bind_ok, bind_tc_ok, meet_eq, is_limit_eq]
      try dsimp only
      simp only [hi2, bind_ok, bind_tc_ok]
      cases lim <;> simp only [bind_ok, Bool.false_eq_true, if_false, if_true, WP.spec_ok] <;>
        refine ⟨⟨by scalar_tac, ?_⟩, by scalar_tac⟩ <;>
        rw [← hinv, hdrop, List.map_cons, foldModel_cons, ← hxe, hi2v] <;> simp
    · have hc : ¬ (i < Slice.len evs) := by
        show ¬ (i.val < (Slice.len evs).val)
        rw [Slice.len_val]; exact hlt
      rw [if_neg hc]
      simp only [WP.spec_ok]
      have hi : evs.length ≤ i.val := by omega
      rw [← hinv, List.drop_eq_nil_of_le hi]
      simp [foldModel, PepTable.anyLimit]
  · exact ⟨by simp, by simp⟩

theorem fold_evaluators_eq (a : RV) (evs : Slice RV) :
    gate.fold_evaluators a evs =
      ok (toV (Pep.composeWith (absV a) (evs.val.map absV)), PepTable.anyLimit (evs.val.map absV)) := by
  obtain ⟨r, hr, hrv⟩ := eq_ok_of_spec (fold_evaluators_spec a evs)
  rw [hr]
  obtain ⟨r1, r2⟩ := r
  simp only [foldModel, Bool.false_or, Prod.mk.injEq] at hrv
  obtain ⟨h1, h2⟩ := hrv
  have : r1 = toV (Pep.composeWith (absV a) (evs.val.map absV)) := by
    rw [← toV_absV r1, h1]; rfl
  simp [this, h2]

/-! ## (1) The extracted `admit` IS the refusal table -/

/-- One normalisation pass: evaluate every test the hypotheses decide, reduce binds and matches
    on constructors. It never fails and never has to close the goal (unlike a closing `simp ..;
    done`, which is rolled back when it does not close, so goals would never shrink: round 5 timed
    out that way, reproduced with the local mock). -/
macro "norm_step" : tactic =>
  `(tactic| try simp only [*, out, K, Pep.permitting, PepTable.spendWorld, bind_ok, bind_tc_ok,
      Aeneas.Std.uncurry_apply_pair, ↓reduceIte, decide_true, decide_false, Bool.false_eq_true,
      Bool.not_true, Bool.not_false, Bool.and_true, Bool.and_false, Bool.or_true, Bool.or_false,
      Bool.true_or, Bool.false_or, Bool.true_and, Bool.false_and, reduceCtorEq, Option.map,
      absV_toV, toV, not_true_eq_false, not_false_eq_true, and_true, and_false, true_and,
      false_and, ite_true, ite_false])

/-- The code computes the LIMIT debt as `if s then true else if a then true else any_limit`
    (with the world threaded through); the table has `s || a || any_limit`. -/
theorem owed_ite {α : Type} (p : α) (s a L : Bool) :
    (if s = true then ok (p, true) else if a = true then ok (p, true) else ok (p, L) :
      Result (α × Bool)) = ok (p, s || a || L) := by
  cases s <;> cases a <;> rfl

theorem admit_eq (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64) :
    gate.admit ports w f auth evs now =
      ok (out (PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val)) := by
  obtain ⟨signed, token, issued_at, expires_at, capability, epoch, contain_ok, has_transformed,
    payload⟩ := f
  unfold gate.admit
  -- Aeneas elaborates `let (a, b) ← m` as `bind m (Aeneas.Std.uncurry fun a b => ..)`
  -- (printed `let (a, b) := ..`); `uncurry_apply_pair` reduces it once `m` is `ok (x, y)`.
  -- Neither `simp only [bind_ok]` nor `dsimp only` does (round-3 probe).
  simp only [fold_evaluators_eq, bind_ok, bind_tc_ok, Aeneas.Std.uncurry_apply_pair, ports,
    meet_eq, is_defer_eq, permits_eq, is_contain_eq, is_limit_eq, absV_toV]
  simp only [PepTable.table, PepTable.tail, absF, Pep.final]
  -- The effective verdict, the LIMIT flags and the I/O answers become case variables, so that
  -- every test in both the code and the table is decided by a case and closes by evaluation.
  -- `generalize` needs one type-correct abstraction of every occurrence at once and fails here
  -- (round 5, reproduced with the local mock); rewriting each occurrence with an equation does not.
  obtain ⟨E, hE⟩ : ∃ E, Pep.meet (absV signed) (Pep.composeWith (absV auth) (evs.val.map absV)) = E :=
    ⟨_, rfl⟩
  simp only [hE]
  clear hE
  -- the table's `decide` carries the instance at `(absF ..).signed`: only a defeq match (as
  -- `generalize` does) finds it, a syntactic `simp only [h]` does not
  generalize decide (absV signed = Pep.Verdict.limit) = s
  generalize decide (absV auth = Pep.Verdict.limit) = a
  generalize PepTable.anyLimit (evs.val.map absV) = L
  -- one LIMIT-debt flag on both sides
  simp only [owed_ite, bind_ok, Aeneas.Std.uncurry_apply_pair]
  obtain ⟨O, hO⟩ : ∃ O, (s || a || L) = O := ⟨_, rfl⟩
  simp only [hO]
  clear hO
  -- rows 15, 16 (DEFER, DENY): decided by E alone
  cases E <;> norm_step
  -- row 17 (token), 18 (not yet valid), 19 (expired: none or now >= exp)
  all_goals rcases token with _ | c
  all_goals norm_step
  all_goals by_cases h18 : now.val < issued_at.val
  all_goals try have h18' : issued_at > now := h18
  all_goals try have h18' : ¬ issued_at > now := h18
  all_goals norm_step
  all_goals rcases expires_at with _ | e
  all_goals norm_step
  all_goals by_cases h19 : e.val ≤ now.val
  all_goals try have h19' : now ≥ e := h19
  all_goals try have h19' : ¬ now ≥ e := h19
  all_goals norm_step
  -- row 20 (capability), 21 (revocation, epoch)
  all_goals rcases capability with _ | c
  all_goals norm_step
  all_goals rcases hr : w.revoked with _ | (_ | _)
  all_goals norm_step
  all_goals rcases hm : w.minEpoch with _ | m
  all_goals norm_step
  all_goals by_cases hep : epoch.val < m.val
  all_goals try have hep' : epoch < m := hep
  all_goals try have hep' : ¬ epoch < m := hep
  all_goals norm_step
  -- row 22 (CONTAIN), 23 (LIMIT without payload)
  all_goals cases contain_ok
  all_goals norm_step
  all_goals cases O
  all_goals cases has_transformed
  all_goals norm_step
  -- payload row, 24 (audit intent), 25 (the one-time spend)
  all_goals rcases payload with _ | c
  all_goals norm_step
  all_goals cases ha : w.auditUp
  all_goals norm_step
  all_goals cases hst : w.store
  all_goals norm_step
  all_goals by_cases ht : (Pep.trySpend w.spent w.id e.val).2 = true
  all_goals norm_step
  all_goals simp [*, out, K, Pep.permitting, PepTable.spendWorld, Aeneas.Std.uncurry_apply_pair]

/-! ## (3) The PepOblig facts, stated directly on the extracted code -/

/-- Never panics, never diverges, for every world and every input. -/
theorem admit_total (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64) :
    ∃ r w', gate.admit ports w f auth evs now = ok (r, w') :=
  ⟨_, _, by rw [admit_eq]; try rfl⟩

/-- Refinement, both directions: the shipped gate grants (`Ok v`) iff every row before the spend
    passes and the Pep model's step at the PEP clock grants the spend; `v` is `Pep.final`. -/
theorem admit_grant_iff (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64)
    (v : RV) (r : core.result.Result RV code.Code) (w' : W)
    (h : gate.admit ports w f auth evs now = ok (r, w')) :
    r = core.result.Result.Ok v ↔
      absV v = Pep.final (absV f.signed) (absV auth) (evs.val.map absV) ∧
      ∃ exp, PepTable.Pre (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val exp ∧
        (Pep.step ⟨w.spent, now.val⟩ now.val (PepTable.opOf w exp)).2 = true := by
  rw [admit_eq] at h
  have h' := Result.ok_injective h
  have key := PepTable.table_grant_iff K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val (absV v)
  have hfs : (absF f).signed = absV f.signed := rfl
  rw [hfs] at key
  generalize ht : PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val = t at h' key
  obtain ⟨t1, t2⟩ := t
  cases t1 with
  | ok u =>
    simp only [out, Prod.mk.injEq] at h'
    obtain ⟨rfl, rfl⟩ := h'
    simp only [Except.ok.injEq] at key
    constructor
    · intro hv
      cases hv
      rw [← key]; simp
    · intro hv
      have := key.mpr ⟨hv.1, hv.2⟩
      subst this
      simp
  | error c =>
    simp only [out, Prod.mk.injEq] at h'
    obtain ⟨rfl, rfl⟩ := h'
    constructor
    · intro hv; cases hv
    · intro hv
      have := key.mpr ⟨hv.1, hv.2⟩
      cases this

/-- Expiry on the shipped code: a grant needs `expires_at = Some e`, `issued_at <= now` and
    `now < e` (the PEP clock strictly before the expiry). -/
theorem admit_grant_unexpired (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64)
    (v : RV) (w' : W) (h : gate.admit ports w f auth evs now = ok (core.result.Result.Ok v, w')) :
    ∃ e, f.expires_at = some e ∧ f.issued_at.val ≤ now.val ∧ now.val < e.val := by
  rw [admit_eq] at h
  have h' := Result.ok_injective h
  generalize ht : PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val = t at h'
  obtain ⟨t1, t2⟩ := t
  cases t1 with
  | ok u =>
    obtain ⟨exp, hexp, hiss, hlt⟩ := PepTable.table_grant_unexpired K (fun m => m.val) w (absF f)
      (absV auth) (evs.val.map absV) now.val u (by rw [ht])
    have hiss' : f.issued_at.val ≤ now.val := hiss
    have hexp' : f.expires_at.map (fun e => e.val) = some exp := hexp
    cases hfe : f.expires_at with
    | none => simp [hfe] at hexp'
    | some e =>
      simp [hfe] at hexp'
      exact ⟨e, rfl, hiss', by omega⟩
  | error c => simp [out] at h'

/-- `Pep.final_permitting` on the shipped code: a grant needs the signed, the authority and every
    evaluator verdict to permit. -/
theorem admit_grant_permitting (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV)
    (now : Std.I64) (v : RV) (w' : W)
    (h : gate.admit ports w f auth evs now = ok (core.result.Result.Ok v, w')) :
    Pep.permitting (absV f.signed) = true ∧ Pep.permitting (absV auth) = true ∧
      ∀ e ∈ evs.val, Pep.permitting (absV e) = true := by
  rw [admit_eq] at h
  have h' := Result.ok_injective h
  generalize ht : PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val = t at h'
  obtain ⟨t1, t2⟩ := t
  cases t1 with
  | ok u =>
    have hp := PepTable.table_grant_permitting K (fun m => m.val) w (absF f) (absV auth)
      (evs.val.map absV) now.val u (by rw [ht])
    refine ⟨hp.1, hp.2.1, fun e he => hp.2.2 (absV e) (List.mem_map_of_mem he)⟩
  | error c => simp [out] at h'

/-- `Pep.store_down_refuses` on the shipped code. -/
theorem admit_store_down (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64)
    (hd : w.store = .down) :
    ∃ r w', gate.admit ports w f auth evs now = ok (r, w') ∧
      (∀ v, r ≠ core.result.Result.Ok v) ∧ w'.spent = w.spent := by
  have hsd := PepTable.table_store_down K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val hd
  rw [admit_eq]
  generalize ht : PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val = t at hsd
  obtain ⟨t1, t2⟩ := t
  cases t1 with
  | ok u => exact absurd rfl (hsd.1 u)
  | error c => exact ⟨_, _, rfl, fun v hv => (by cases hv), hsd.2⟩

/-- `Pep.held_refuses` on the shipped code: a held (or expired) token is never granted. -/
theorem admit_held_refuses (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64)
    (e : Std.I64) (hexp : f.expires_at = some e) (hheld : Pep.Held w.id e.val ⟨w.spent, now.val⟩) :
    ∃ r w', gate.admit ports w f auth evs now = ok (r, w') ∧ ∀ v, r ≠ core.result.Result.Ok v := by
  have hr := PepTable.table_held_refuses K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV)
    now.val e.val (by simp [absF, hexp]) hheld
  rw [admit_eq]
  generalize ht : PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val = t at hr
  obtain ⟨t1, t2⟩ := t
  cases t1 with
  | ok u => exact absurd rfl (hr u)
  | error c => exact ⟨_, _, rfl, fun v hv => by cases hv⟩

/-- `Pep.step_held` on the shipped code: a held record stays held across any call. -/
theorem admit_keeps_held (w : W) (f : gate.Facts) (auth : RV) (evs : Slice RV) (now : Std.I64)
    (id : Nat) (e : Int) (hheld : Pep.Held id e ⟨w.spent, now.val⟩) :
    ∃ r w', gate.admit ports w f auth evs now = ok (r, w') ∧ Pep.Held id e ⟨w'.spent, now.val⟩ := by
  have hk := PepTable.table_keeps_held K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV)
    now.val id e hheld
  rw [admit_eq]
  generalize ht : PepTable.table K (fun m => m.val) w (absF f) (absV auth) (evs.val.map absV) now.val = t at hk
  obtain ⟨t1, t2⟩ := t
  cases t1 with
  | ok u => exact ⟨_, _, rfl, hk⟩
  | error c => exact ⟨_, _, rfl, hk⟩

/-! ## Non-vacuity on the extracted code

The computations are the pure PepTable lemmas `table_permit_then_replay` and `table_deny_wit`
(checked by the model job too). Here they are carried over to the extracted `gate.admit` through
`admit_eq`; the last two theorems are fully closed (concrete facts, world and slices). -/

/-- The world of the witnesses: no record spent, token id 1, store up, not revoked, minimum epoch
    0, audit up. -/
def w0 : W := ⟨[], 1, .up, some false, some 0#u64, true, []⟩

theorem witness_permit_then_replay (f : gate.Facts) (now e : Std.I64)
    (evs0 : Slice RV) (hnone : evs0.val = [])
    (hs : f.signed = .Allow) (ht : f.token = none) (hi : f.issued_at.val ≤ now.val)
    (he : f.expires_at = some e) (hlt : now.val < e.val) (hc : f.capability = none)
    (hep : f.epoch.val = 0) (hp : f.payload = none) :
    ∃ w1, gate.admit ports w0 f .Allow evs0 now = ok (.Ok .Allow, w1) ∧
      ∃ w2, gate.admit ports w1 f .Allow evs0 now = ok (.Err .AlreadySpent, w2) := by
  have hA : absV dos_core.verdict.Verdict.Allow = Pep.Verdict.allow := rfl
  have hl : evs0.val.map absV = [] := by simp [hnone]
  obtain ⟨h1, h2⟩ := PepTable.table_permit_then_replay K (fun m => m.val) w0 (absF f) now.val e.val
    (0#u64) (by simp [absF, hs, absV]) (by simp [absF, ht]) hi (by simp [absF, he]) hlt
    (by simp [absF, hc]) rfl rfl
    (by first | simp [absF, hep] | (show (0#u64).val ≤ f.epoch.val; rw [hep]; rfl) | scalar_tac)
    (by simp [absF, hp]) rfl rfl rfl
  have e1 := admit_eq w0 f .Allow evs0 now
  rw [hA, hl] at e1
  generalize ht1 : PepTable.table K (fun m => m.val) w0 (absF f) .allow [] now.val = t1 at e1 h1 h2
  obtain ⟨r1, w1⟩ := t1
  simp only at h1 h2
  subst h1
  refine ⟨w1, by first | exact e1 | simpa [out, toV] using e1, ?_⟩
  have e2 := admit_eq w1 f .Allow evs0 now
  rw [hA, hl] at e2
  generalize ht2 : PepTable.table K (fun m => m.val) w1 (absF f) .allow [] now.val = t2 at e2 h2
  obtain ⟨r2, w2⟩ := t2
  simp only at h2
  subst h2
  exact ⟨w2, by first | exact e2 | simpa [out, K] using e2⟩

/-- Deny witness: a live DENY evaluator refuses an otherwise valid ALLOW decision. -/
theorem witness_deny (w : W) (f : gate.Facts) (now : Std.I64) (hs : f.signed = .Allow)
    (deny_evs : Slice RV) (hdeny : deny_evs.val = [dos_core.verdict.Verdict.Deny]) :
    ∃ w', gate.admit ports w f .Allow deny_evs now = ok (.Err .VerdictDeny, w') := by
  have hA : absV dos_core.verdict.Verdict.Allow = Pep.Verdict.allow := rfl
  have hl : deny_evs.val.map absV = [Pep.Verdict.deny] := by simp [hdeny, absV]
  have h1 := PepTable.table_deny_wit K (fun m => m.val) w (absF f) now.val (by simp [absF, hs, absV])
  have e1 := admit_eq w f .Allow deny_evs now
  rw [hA, hl] at e1
  generalize ht1 : PepTable.table K (fun m => m.val) w (absF f) .allow [.deny] now.val = t1 at e1 h1
  obtain ⟨r1, w1⟩ := t1
  simp only at h1
  subst h1
  exact ⟨w1, by first | exact e1 | simpa [out, K] using e1⟩

/-- Concrete facts for the closed witnesses: ALLOW, issued at 0, expires at 100, epoch 0. -/
def f0 : gate.Facts := ⟨.Allow, none, 0#i64, some 100#i64, none, 0#u64, false, false, none⟩

/-- Fully closed: on the concrete world `w0`, facts `f0`, clock 50 and the empty evaluator
    slice, the shipped gate grants once and refuses the replay. -/
theorem witness_closed_permit_then_replay :
    ∃ w1, gate.admit ports w0 f0 .Allow (Slice.new RV) 50#i64 = ok (.Ok .Allow, w1) ∧
      ∃ w2, gate.admit ports w1 f0 .Allow (Slice.new RV) 50#i64 = ok (.Err .AlreadySpent, w2) :=
  witness_permit_then_replay f0 50#i64 100#i64 (Slice.new RV) (Slice.new_val RV) rfl rfl
    (by first | decide | simp [f0] | scalar_tac) rfl (by first | decide | simp [f0] | scalar_tac) rfl
    (by first | rfl | simp [f0] | scalar_tac) rfl

/-- Fully closed: the slice `[Deny]` refuses the same facts on the same world. -/
theorem witness_closed_deny :
    ∃ w', gate.admit ports w0 f0 .Allow
      (Slice.from [dos_core.verdict.Verdict.Deny] (by
        -- every alternative must CLOSE the goal: round 4 stopped at a `simp` that left
        -- `1 ≤ Usize.max` (Usize.max is an irreducible_def; scalar_tac knows its bounds)
        first
          | (simp only [List.length_singleton]; scalar_tac)
          | scalar_tac
          | (simp; scalar_tac)
          | (simp [Usize.max_def, Usize.numBits_def]; cases System.Platform.numBits_eq <;> simp [*]))) 50#i64 =
        ok (.Err .VerdictDeny, w') :=
  witness_deny w0 f0 50#i64 rfl _ (Slice.from_val _ _)

end dos_pep.refine
