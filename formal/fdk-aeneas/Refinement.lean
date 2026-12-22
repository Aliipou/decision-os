/-
F3-FDK refinement: the Aeneas extraction of the REAL `crates/dos-consent/src/legit.rs` (and
`dos_core::verdict::meet`) computes the Lean spec `FdkSpec.gate` (resp. `FdkSpec.meetS`), for every
input, with no panic and no divergence, in both directions. Composed with `FdkSpec.gate_bridge*`,
the Rust gate's outcome is `CoreV2.decideN`'s (status/refine-fdk.md for the exact scope).

Built only in CI (`.github/workflows/refine-fdk.yml`), against the extraction of the commit under
test. The workflow rewrites the two `import V.` prefixes below per variant (original and each
mutant); nothing else in this file changes between variants.

Shape-robustness: the generated bodies are unfolded with `fdk_unfold` (equation lemma, `unfold`, or
`simp only`) and closed by case analysis, so the proofs do not depend on how Aeneas lays out
`if`/`match`/`bind`; they DO depend on the behaviour, which is the point (a mutant fails them).
-/
import Aeneas
import V.DosConsent.Funs
import V.DosCore.Funs
import FdkSpec

open Aeneas Aeneas.Std Result

namespace FdkRefine

/-- Unfold one generated definition, whatever equation form Aeneas/Lean produced for it. -/
macro "fdk_unfold" f:ident : tactic =>
  `(tactic| first | (rw [$f:ident]) | (unfold $f:ident) | (simp only [$f:ident]))

@[simp] theorem bind_ok' {α β : Type} (x : α) (f : α → Result β) :
    (Bind.bind (Result.ok x) f : Result β) = f x := rfl

/-! ### Abstraction of the generated types -/

abbrev RecClass := dos_consent.legit.RecClass
abbrev Records := dos_consent.legit.Records
abbrev PersonScan := dos_consent.legit.PersonScan
abbrev Persons := dos_consent.legit.Persons
abbrev Missing := dos_consent.legit.Missing
abbrev GateOutcome := dos_consent.legit.GateOutcome
abbrev Refusal := dos_consent.error.Refusal
abbrev Verdict := dos_core.verdict.Verdict

def absRC : RecClass → FdkSpec.RC
  | .Valid => .valid
  | .Inalienable => .inal
  | .Stale => .stale
  | .Disavowed => .disav
  | .Other => .other

def absRecs : Records → List FdkSpec.RC
  | .Nil => []
  | .Cons c tl => absRC c :: absRecs tl

def absPS : PersonScan → FdkSpec.PS
  | .Unreadable => .unreadable
  | .Read rs => .read (absRecs rs)

def absPs : Persons → List FdkSpec.PS
  | .Nil => []
  | .Cons p tl => absPS p :: absPs tl

def concMiss : FdkSpec.Miss → Missing
  | .no => .No
  | .missing => .Missing
  | .disav => .Disavowed

def absGO : GateOutcome → FdkSpec.GO
  | .Allow => .allow
  | .DenyMalformed => .denyMalformed
  | .DeferNeedsUnknown => .deferNeedsUnknown
  | .DenyInalienable => .denyInal
  | .DeferStale => .deferStale
  | .DeferMissing => .deferMissing
  | .DeferDisavowed => .deferDisav

def concGO : FdkSpec.GO → GateOutcome
  | .allow => .Allow
  | .denyMalformed => .DenyMalformed
  | .deferNeedsUnknown => .DeferNeedsUnknown
  | .denyInal => .DenyInalienable
  | .deferStale => .DeferStale
  | .deferMissing => .DeferMissing
  | .deferDisav => .DeferDisavowed

theorem absGO_concGO (o : FdkSpec.GO) : absGO (concGO o) = o := by cases o <;> rfl
theorem concGO_absGO (o : GateOutcome) : concGO (absGO o) = o := by cases o <;> rfl

/-- The abstraction is onto: every spec scan is the image of a Rust value (so the theorems below
    cover every spec input, not only some). -/
def concRecs : List FdkSpec.RC → Records
  | [] => .Nil
  | c :: tl => .Cons (match c with
      | .valid => .Valid | .inal => .Inalienable | .stale => .Stale | .disav => .Disavowed
      | .other => .Other) (concRecs tl)

def concPs : List FdkSpec.PS → Persons
  | [] => .Nil
  | .unreadable :: tl => .Cons .Unreadable (concPs tl)
  | .read rs :: tl => .Cons (.Read (concRecs rs)) (concPs tl)

theorem absRecs_concRecs : ∀ (l : List FdkSpec.RC), absRecs (concRecs l) = l
  | [] => rfl
  | c :: tl => by cases c <;> simp [concRecs, absRecs, absRC, absRecs_concRecs tl]

theorem absPs_concPs : ∀ (l : List FdkSpec.PS), absPs (concPs l) = l
  | [] => rfl
  | .unreadable :: tl => by simp [concPs, absPs, absPS, absPs_concPs tl]
  | .read rs :: tl => by simp [concPs, absPs, absPS, absRecs_concRecs, absPs_concPs tl]

/-! ### The record predicates -/

theorem has_valid_spec : ∀ (r : Records),
    dos_consent.legit.has_valid r = ok (FdkSpec.has .valid (absRecs r))
  | .Nil => by fdk_unfold dos_consent.legit.has_valid; simp [absRecs, FdkSpec.has]
  | .Cons c tl => by
    have ih := has_valid_spec tl
    fdk_unfold dos_consent.legit.has_valid
    cases c <;> simp [absRecs, absRC, FdkSpec.has, ih]

theorem has_inalienable_spec : ∀ (r : Records),
    dos_consent.legit.has_inalienable r = ok (FdkSpec.has .inal (absRecs r))
  | .Nil => by fdk_unfold dos_consent.legit.has_inalienable; simp [absRecs, FdkSpec.has]
  | .Cons c tl => by
    have ih := has_inalienable_spec tl
    fdk_unfold dos_consent.legit.has_inalienable
    cases c <;> simp [absRecs, absRC, FdkSpec.has, ih]

theorem has_stale_spec : ∀ (r : Records),
    dos_consent.legit.has_stale r = ok (FdkSpec.has .stale (absRecs r))
  | .Nil => by fdk_unfold dos_consent.legit.has_stale; simp [absRecs, FdkSpec.has]
  | .Cons c tl => by
    have ih := has_stale_spec tl
    fdk_unfold dos_consent.legit.has_stale
    cases c <;> simp [absRecs, absRC, FdkSpec.has, ih]

theorem has_disavowed_spec : ∀ (r : Records),
    dos_consent.legit.has_disavowed r = ok (FdkSpec.has .disav (absRecs r))
  | .Nil => by fdk_unfold dos_consent.legit.has_disavowed; simp [absRecs, FdkSpec.has]
  | .Cons c tl => by
    have ih := has_disavowed_spec tl
    fdk_unfold dos_consent.legit.has_disavowed
    cases c <;> simp [absRecs, absRC, FdkSpec.has, ih]

/-! ### The person predicates -/

theorem any_inalienable_spec : ∀ (ps : Persons),
    dos_consent.legit.any_inalienable ps = ok (FdkSpec.anyInal (absPs ps))
  | .Nil => by fdk_unfold dos_consent.legit.any_inalienable; simp [absPs, FdkSpec.anyInal]
  | .Cons p tl => by
    have ih := any_inalienable_spec tl
    fdk_unfold dos_consent.legit.any_inalienable
    cases p with
    | Unreadable => simp [absPs, absPS, FdkSpec.anyInal, ih]
    | Read rs =>
      simp only [absPs, absPS, FdkSpec.anyInal, has_inalienable_spec, has_valid_spec, bind_ok']
      cases FdkSpec.has .inal (absRecs rs) <;> simp [ih]

theorem any_stale_spec : ∀ (ps : Persons),
    dos_consent.legit.any_stale ps = ok (FdkSpec.anyStale (absPs ps))
  | .Nil => by fdk_unfold dos_consent.legit.any_stale; simp [absPs, FdkSpec.anyStale]
  | .Cons p tl => by
    have ih := any_stale_spec tl
    fdk_unfold dos_consent.legit.any_stale
    cases p with
    | Unreadable => simp [absPs, absPS, FdkSpec.anyStale]
    | Read rs =>
      simp only [absPs, absPS, FdkSpec.anyStale, has_stale_spec, bind_ok']
      cases FdkSpec.has .stale (absRecs rs) <;> simp [ih]

theorem first_missing_spec : ∀ (ps : Persons),
    dos_consent.legit.first_missing ps = ok (concMiss (FdkSpec.firstMissing (absPs ps)))
  | .Nil => by fdk_unfold dos_consent.legit.first_missing; simp [absPs, FdkSpec.firstMissing, concMiss]
  | .Cons p tl => by
    have ih := first_missing_spec tl
    fdk_unfold dos_consent.legit.first_missing
    cases p with
    | Unreadable => simp [absPs, absPS, FdkSpec.firstMissing, ih]
    | Read rs =>
      simp only [absPs, absPS, FdkSpec.firstMissing, has_valid_spec, has_disavowed_spec, bind_ok']
      cases FdkSpec.has .valid (absRecs rs) <;> cases FdkSpec.has .disav (absRecs rs) <;>
        simp [ih, concMiss]

/-! ### The gate: total correctness, both directions -/

/-- `gate_core` returns (no panic, no divergence) exactly the spec's outcome, for every input. -/
theorem gate_core_spec (m nk ia cur : Bool) (ps : Persons) :
    dos_consent.legit.gate_core m nk ia cur ps =
      ok (concGO (FdkSpec.gate m nk ia cur (absPs ps))) := by
  fdk_unfold dos_consent.legit.gate_core
  simp only [any_inalienable_spec, any_stale_spec, first_missing_spec, bind_ok']
  unfold FdkSpec.gate
  cases m <;> cases nk <;> cases ia <;> cases cur <;>
    cases FdkSpec.anyInal (absPs ps) <;> cases FdkSpec.anyStale (absPs ps) <;>
    cases FdkSpec.firstMissing (absPs ps) <;> simp [concGO, concMiss]

/-- Soundness: whatever `gate_core` returns is the spec's outcome. -/
theorem gate_core_refines (m nk ia cur : Bool) (ps : Persons) (o : GateOutcome)
    (h : dos_consent.legit.gate_core m nk ia cur ps = ok o) :
    absGO o = FdkSpec.gate m nk ia cur (absPs ps) := by
  rw [gate_core_spec] at h
  cases h
  exact absGO_concGO _

/-- Completeness: for every spec input (every list of persons, via `concPs`), `gate_core` returns
    the spec's outcome; it never fails and never diverges. -/
theorem gate_core_complete (m nk ia cur : Bool) (l : List FdkSpec.PS) :
    ∃ o, dos_consent.legit.gate_core m nk ia cur (concPs l) = ok o ∧
      absGO o = FdkSpec.gate m nk ia cur l :=
  ⟨_, gate_core_spec m nk ia cur (concPs l), by rw [absGO_concGO, absPs_concPs]⟩

/-! ### The security properties, on the extracted code -/

/-- DENY absorbs (E2E-15): an inalienable action or any signed waiver is DENY, whatever the
    freshness and every other person's records. -/
theorem rust_deny_absorbing (ia cur : Bool) (ps : Persons)
    (h : ia = true ∨ FdkSpec.anyInal (absPs ps) = true) :
    dos_consent.legit.gate_core false true ia cur ps = ok .DenyInalienable := by
  rw [gate_core_spec, FdkSpec.gate_deny_absorbing cur ia _ h]; rfl

/-- E-B7: a record classified `Inalienable` of ANY readable person is DENY, also with stale
    sources, unreadable persons and valid consents next to it. -/
theorem rust_waiver_denies (ia cur : Bool) (ps : Persons) (rs : List FdkSpec.RC)
    (hm : FdkSpec.PS.read rs ∈ absPs ps) (hi : FdkSpec.RC.inal ∈ rs) :
    dos_consent.legit.gate_core false true ia cur ps = ok .DenyInalienable := by
  rw [gate_core_spec, FdkSpec.gate_waiver_denies cur ia _ rs hm hi]; rfl

/-- ALLOW exactly with positive support from every needed person. -/
theorem rust_allow_iff (m nk ia cur : Bool) (ps : Persons) :
    dos_consent.legit.gate_core m nk ia cur ps = ok .Allow ↔
      m = false ∧ nk = true ∧ ia = false ∧ FdkSpec.anyInal (absPs ps) = false ∧ cur = true ∧
        FdkSpec.anyStale (absPs ps) = false ∧ FdkSpec.allValid (absPs ps) = true := by
  rw [gate_core_spec, ← FdkSpec.gate_allow_iff]
  constructor
  · intro h; cases h' : FdkSpec.gate m nk ia cur (absPs ps) <;> simp_all [concGO]
  · intro h; rw [h]; rfl

/-- Stale sources are DEFER unless DENY applies first. -/
theorem rust_stale_defers (cur : Bool) (ps : Persons) (h0 : FdkSpec.anyInal (absPs ps) = false)
    (h : cur = false ∨ FdkSpec.anyStale (absPs ps) = true) :
    dos_consent.legit.gate_core false true false cur ps = ok .DeferStale := by
  rw [gate_core_spec, FdkSpec.gate_stale_defers cur _ h0 h]; rfl

/-- THE LAYER THEOREM. For a world `W` whose records the Rust scan classifies as Lean's `classify`
    does (`ClassifyFaithful`: the record-level checks, NOT proved here), the extracted gate returns
    (no panic, no divergence) an outcome that is `CoreV2.decideN`'s: the same verdict, exactly the
    same outcome for ALLOW / DENY / DEFER(stale), and the DEFER reasons related as in
    `FdkSpec.gate_bridge_exact`. -/
theorem rust_refines_decideN (W : CoreV2.CWorld) (rd : FdkSpec.Rd) (req : CoreV2.CReq)
    (n : CoreV2.NeedsV2) (t : Int) (ps : Persons)
    (hc : FdkSpec.ClassifyFaithful W rd req n t (absPs ps)) :
    ∃ o, dos_consent.legit.gate_core false true (decide (n.rclass = .inalienable)) W.current ps
        = ok o ∧
      FdkSpec.coarse (FdkSpec.toCOut (absGO o)) = FdkSpec.coarse (CoreV2.decideN W rd req n t) ∧
      (o = .Allow ↔ CoreV2.decideN W rd req n t = .allow) ∧
      (o = .DenyInalienable ↔ CoreV2.decideN W rd req n t = .deny .inalienable) ∧
      (o = .DeferStale ↔ CoreV2.decideN W rd req n t = .defer .stale) ∧
      (o = .DeferDisavowed → CoreV2.decideN W rd req n t = .defer .disavowed) ∧
      (CoreV2.decideN W rd req n t = .defer .missing → o = .DeferMissing) := by
  have hg : FdkSpec.gate false true (decide (n.rclass = .inalienable)) W.current (absPs ps) =
      FdkSpec.gateN W rd req n t := by unfold FdkSpec.gateN; rw [hc]
  obtain ⟨e1, e2, e3, e4, e5⟩ := FdkSpec.gate_bridge_exact W rd req n t
  refine ⟨_, gate_core_spec _ _ _ _ ps, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [absGO_concGO, hg]; exact FdkSpec.gate_bridge W rd req n t
  all_goals rw [hg]
  · rw [← e1]; constructor
    · intro h; have := congrArg absGO h; rwa [absGO_concGO] at this
    · intro h; rw [h]; rfl
  · rw [← e2]; constructor
    · intro h; have := congrArg absGO h; rwa [absGO_concGO] at this
    · intro h; rw [h]; rfl
  · rw [← e3]; constructor
    · intro h; have := congrArg absGO h; rwa [absGO_concGO] at this
    · intro h; rw [h]; rfl
  · intro h; apply e4; have := congrArg absGO h; rwa [absGO_concGO] at this
  · intro h; rw [e5 h]; rfl

/-! ### The classification and the reported reason -/

theorem class_of_inal_iff (e : Refusal) :
    dos_consent.legit.class_of e = ok .Inalienable ↔ e = .InalienableRight := by
  cases e <;> simp [dos_consent.legit.class_of]

theorem class_of_stale_iff (e : Refusal) :
    dos_consent.legit.class_of e = ok .Stale ↔ e = .SourcesStale := by
  cases e <;> simp [dos_consent.legit.class_of]

theorem class_of_disav_iff (e : Refusal) :
    dos_consent.legit.class_of e = ok .Disavowed ↔ e = .ConsentDisavowed := by
  cases e <;> simp [dos_consent.legit.class_of]

/-- A refusal is never classified valid, and the classification always returns. -/
theorem class_of_total_not_valid (e : Refusal) :
    ∃ c, dos_consent.legit.class_of e = ok c ∧ c ≠ .Valid := by
  cases e <;> simp [dos_consent.legit.class_of]

theorem outcome_refusal_spec (o : GateOutcome) :
    (dos_consent.legit.outcome_refusal o = ok none ↔ o = .Allow) ∧
    (dos_consent.legit.outcome_refusal o = ok (some .InalienableRight) ↔ o = .DenyInalienable) ∧
    (dos_consent.legit.outcome_refusal o = ok (some .MalformedRequest) ↔ o = .DenyMalformed) ∧
    (dos_consent.legit.outcome_refusal o = ok (some .SourcesStale) ↔ o = .DeferStale) := by
  cases o <;> simp [dos_consent.legit.outcome_refusal]

/-! ### The verdict lattice (`dos_core::verdict::meet`, E2E-15) -/

def absV : Verdict → FdkSpec.V
  | .Allow => .allow | .Limit => .limit | .Contain => .contain | .Defer => .defer | .Deny => .deny

def concV : FdkSpec.V → Verdict
  | .allow => .Allow | .limit => .Limit | .contain => .Contain | .defer => .Defer | .deny => .Deny

/-- `meet` returns (no panic) the spec meet, for every pair. -/
theorem meet_spec (a b : Verdict) :
    dos_core.verdict.meet a b = ok (concV (FdkSpec.meetS (absV a) (absV b))) := by
  cases a <;> cases b <;>
    first
    | rfl
    | (simp +decide [dos_core.verdict.meet, dos_core.verdict.Verdict.rank, FdkSpec.meetS,
        FdkSpec.rankS, absV, concV])
    | (fdk_unfold dos_core.verdict.meet; simp +decide [dos_core.verdict.Verdict.rank,
        FdkSpec.meetS, FdkSpec.rankS, absV, concV])

theorem rust_meet_deny_absorbing (a : Verdict) :
    dos_core.verdict.meet .Deny a = ok .Deny ∧ dos_core.verdict.meet a .Deny = ok .Deny := by
  cases a <;> simp [meet_spec, absV, concV, FdkSpec.meetS, FdkSpec.rankS]

theorem rust_meet_allow_identity (a : Verdict) :
    dos_core.verdict.meet .Allow a = ok a ∧ dos_core.verdict.meet a .Allow = ok a := by
  cases a <;> simp [meet_spec, absV, concV, FdkSpec.meetS, FdkSpec.rankS]

/-! ### Non-vacuity, on the extracted code -/

theorem witness_allow :
    dos_consent.legit.gate_core false true false true
      (.Cons (.Read (.Cons .Other (.Cons .Valid .Nil))) .Nil) = ok .Allow := by
  rw [gate_core_spec]; rfl

theorem witness_waiver_denies_next_to_valid :
    dos_consent.legit.gate_core false true false true
      (.Cons (.Read (.Cons .Valid .Nil)) (.Cons (.Read (.Cons .Valid (.Cons .Inalienable .Nil))) .Nil))
      = ok .DenyInalienable := by
  rw [gate_core_spec]; rfl

theorem witness_waiver_beats_stale :
    dos_consent.legit.gate_core false true false false
      (.Cons .Unreadable (.Cons (.Read (.Cons .Inalienable .Nil)) .Nil)) = ok .DenyInalienable := by
  rw [gate_core_spec]; rfl

theorem witness_stale :
    dos_consent.legit.gate_core false true false true
      (.Cons (.Read (.Cons .Valid .Nil)) (.Cons .Unreadable .Nil)) = ok .DeferStale := by
  rw [gate_core_spec]; rfl

theorem witness_missing_and_disavowed :
    dos_consent.legit.gate_core false true false true (.Cons (.Read (.Cons .Other .Nil)) .Nil)
      = ok .DeferMissing ∧
    dos_consent.legit.gate_core false true false true (.Cons (.Read (.Cons .Disavowed .Nil)) .Nil)
      = ok .DeferDisavowed := by
  constructor <;> (rw [gate_core_spec]; rfl)

theorem witness_meet : dos_core.verdict.meet .Allow .Limit = ok .Limit ∧
    dos_core.verdict.meet .Defer .Deny = ok .Deny ∧ dos_core.verdict.meet .Deny .Allow = ok .Deny := by
  refine ⟨?_, ?_, ?_⟩ <;> simp [meet_spec, absV, concV, FdkSpec.meetS, FdkSpec.rankS]

/-- The layer theorem's hypothesis is satisfiable: a concrete Rust scan is `ClassifyFaithful` for
    the CoreV2 vector world, and the extracted gate ALLOWs there (and DENYs with a waiver). -/
theorem witness_layer_allow :
    ∃ ps : Persons, FdkSpec.ClassifyFaithful CoreV2.worldW CoreV2.rdW CoreV2.reqW CoreV2.needsW 50
        (absPs ps) ∧
      dos_consent.legit.gate_core false true false CoreV2.worldW.current ps = ok .Allow := by
  refine ⟨concPs (FdkSpec.scanOf CoreV2.worldW CoreV2.rdW CoreV2.reqW CoreV2.needsW 50), ?_, ?_⟩
  · unfold FdkSpec.ClassifyFaithful; rw [absPs_concPs]
  · rw [gate_core_spec, absPs_concPs]
    have := (FdkSpec.bridge_witnesses).1
    unfold FdkSpec.gateN at this
    have hd : decide (CoreV2.needsW.rclass = .inalienable) = false := by decide
    rw [hd] at this
    rw [this]; rfl

end FdkRefine
