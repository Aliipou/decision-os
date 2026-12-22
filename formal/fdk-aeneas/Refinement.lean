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
import FdkJudge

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

theorem missing_reason_spec : ∀ (ps : Persons),
    dos_consent.legit.missing_reason ps = ok (concMiss (FdkSpec.missingRec (absPs ps)))
  | .Nil => by
    fdk_unfold dos_consent.legit.missing_reason; simp [absPs, FdkSpec.missingRec, concMiss]
  | .Cons p tl => by
    have ih := missing_reason_spec tl
    fdk_unfold dos_consent.legit.missing_reason
    cases p with
    | Unreadable => simp [absPs, absPS, FdkSpec.missingRec, ih]
    | Read rs =>
      simp only [absPs, absPS, FdkSpec.missingRec, has_valid_spec, has_disavowed_spec, bind_ok', ih]
      cases FdkSpec.has .valid (absRecs rs) <;> cases FdkSpec.has .disav (absRecs rs) <;>
        cases FdkSpec.missingRec (absPs tl) <;> simp [concMiss]

/-! ### The gate: total correctness, both directions -/

/-- `gate_core` returns (no panic, no divergence) exactly the spec's outcome, for every input. -/
theorem gate_core_spec (m nk ia cur : Bool) (ps : Persons) :
    dos_consent.legit.gate_core m nk ia cur ps =
      ok (concGO (FdkSpec.gate m nk ia cur (absPs ps))) := by
  fdk_unfold dos_consent.legit.gate_core
  simp only [any_inalienable_spec, any_stale_spec, missing_reason_spec, FdkSpec.missingRec_eq,
    bind_ok']
  unfold FdkSpec.gate
  cases m <;> cases nk <;> cases ia <;> cases cur <;>
    cases FdkSpec.anyInal (absPs ps) <;> cases FdkSpec.anyStale (absPs ps) <;>
    cases FdkSpec.missingReason (absPs ps) <;> simp [concGO, concMiss]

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
    does (`ClassifyFaithful`; discharged by the record judge below up to `FactsFaithful`), the
    extracted gate returns (no panic, no divergence) EXACTLY `CoreV2.decideN`'s outcome, the
    DEFER reason included (E-F3-1). -/
theorem rust_refines_decideN (W : CoreV2.CWorld) (rd : FdkSpec.Rd) (req : CoreV2.CReq)
    (n : CoreV2.NeedsV2) (t : Int) (ps : Persons)
    (hc : FdkSpec.ClassifyFaithful W rd req n t (absPs ps)) :
    ∃ o, dos_consent.legit.gate_core false true (decide (n.rclass = .inalienable)) W.current ps
        = ok o ∧ FdkSpec.toCOut (absGO o) = CoreV2.decideN W rd req n t := by
  have hg : FdkSpec.gate false true (decide (n.rclass = .inalienable)) W.current (absPs ps) =
      FdkSpec.gateN W rd req n t := by unfold FdkSpec.gateN; rw [hc]
  refine ⟨_, gate_core_spec _ _ _ _ ps, ?_⟩
  rw [absGO_concGO, hg]
  exact FdkSpec.gate_bridge W rd req n t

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

/-! ### The record judge (E-F3-2): `judge_record` computes `FdkJudge.judge`

The generated scalar types are related to the model's `Int`/`Nat` by `.val`. The comparison lemmas
below are stated once and proved with whichever of Aeneas's scalar lemmas the pinned rev offers;
the arithmetic of `len_within` (no overflow) is discharged by `step`/`scalar_tac`. -/

abbrev RecordFacts := dos_consent.legit.RecordFacts

theorem i64_le_iff (x y : Std.I64) : x ≤ y ↔ x.val ≤ y.val := by
  first | exact Iff.rfl | (constructor <;> intro h <;> scalar_tac) | simp
theorem i64_lt_iff (x y : Std.I64) : x < y ↔ x.val < y.val := by
  first | exact Iff.rfl | (constructor <;> intro h <;> scalar_tac) | simp
theorem u64_le_iff (x y : Std.U64) : x ≤ y ↔ x.val ≤ y.val := by
  first | exact Iff.rfl | (constructor <;> intro h <;> scalar_tac) | simp
theorem u64_lt_iff (x y : Std.U64) : x < y ↔ x.val < y.val := by
  first | exact Iff.rfl | (constructor <;> intro h <;> scalar_tac) | simp
theorem u64_eq_iff (x y : Std.U64) : x = y ↔ x.val = y.val := by
  first | (constructor <;> intro h <;> scalar_tac) | simp | exact ⟨fun h => h ▸ rfl, fun h => by scalar_tac⟩

def absRef : Refusal → FdkJudge.Ref
  | .MalformedRequest => .MalformedRequest | .InalienableRight => .InalienableRight
  | .NeedsUnknown => .NeedsUnknown | .SourcesStale => .SourcesStale
  | .ConsentMissing => .ConsentMissing | .ConsentDisavowed => .ConsentDisavowed
  | .BadSignature => .BadSignature | .UnknownPerson => .UnknownPerson
  | .PrincipalNotHuman => .PrincipalNotHuman | .PersonIsActor => .PersonIsActor
  | .NoCapacity => .NoCapacity | .BindingMismatch => .BindingMismatch
  | .RenderingMismatch => .RenderingMismatch | .Illegible => .Illegible
  | .ManifestMissing => .ManifestMissing | .ManifestMismatch => .ManifestMismatch
  | .ManifestUnsigned => .ManifestUnsigned | .DisclosureIncomplete => .DisclosureIncomplete
  | .DisclosureOmitted => .DisclosureOmitted | .TermInvalid => .TermInvalid
  | .NotYetValid => .NotYetValid | .Expired => .Expired
  | .StandingNotAllowed => .StandingNotAllowed | .UsesExhausted => .UsesExhausted
  | .Revoked => .Revoked | .FraudVoided => .FraudVoided

def concRef : FdkJudge.Ref → Refusal
  | .MalformedRequest => .MalformedRequest | .InalienableRight => .InalienableRight
  | .NeedsUnknown => .NeedsUnknown | .SourcesStale => .SourcesStale
  | .ConsentMissing => .ConsentMissing | .ConsentDisavowed => .ConsentDisavowed
  | .BadSignature => .BadSignature | .UnknownPerson => .UnknownPerson
  | .PrincipalNotHuman => .PrincipalNotHuman | .PersonIsActor => .PersonIsActor
  | .NoCapacity => .NoCapacity | .BindingMismatch => .BindingMismatch
  | .RenderingMismatch => .RenderingMismatch | .Illegible => .Illegible
  | .ManifestMissing => .ManifestMissing | .ManifestMismatch => .ManifestMismatch
  | .ManifestUnsigned => .ManifestUnsigned | .DisclosureIncomplete => .DisclosureIncomplete
  | .DisclosureOmitted => .DisclosureOmitted | .TermInvalid => .TermInvalid
  | .NotYetValid => .NotYetValid | .Expired => .Expired
  | .StandingNotAllowed => .StandingNotAllowed | .UsesExhausted => .UsesExhausted
  | .Revoked => .Revoked | .FraudVoided => .FraudVoided

@[simp] theorem concRef_absRef (e : Refusal) : concRef (absRef e) = e := by cases e <;> rfl
@[simp] theorem absRef_concRef (e : FdkJudge.Ref) : absRef (concRef e) = e := by cases e <;> rfl

def absPrin : dos_consent.legit.PrincipalFact → FdkJudge.PrincipalF
  | .Stale => .stale | .Unknown => .unknown | .NotHuman => .notHuman | .Human b => .human b

def absReq : dos_consent.legit.RequesterFact → FdkJudge.RequesterF
  | .Stale => .stale | .Unknown => .unknown | .NotHuman => .notHuman
  | .Human e => .human (e.map absRef)

def absRender : dos_consent.legit.RenderFact → FdkJudge.RenderF
  | .Failed e => .failed (absRef e) | .Digest b => .digest b

def absMF (m : dos_consent.legit.ManifestFacts) : FdkJudge.ManifestF :=
  ⟨m.matching, m.waives, absReq m.requester, m.complete, m.discloses_all, absRender m.render⟩

def absMFct : dos_consent.legit.ManifestFact → FdkJudge.ManifestFct
  | .Stale => .stale | .Absent => .absent | .Present m => .present (absMF m)

def absIdp : dos_consent.legit.IdpFact → FdkJudge.IdpF
  | .Stale => .stale | .Unknown => .unknown | .Known b => .known b

def absCap (c : dos_consent.legit.CapFact) : FdkJudge.CapF :=
  ⟨absIdp c.idp, c.person_eq, c.human, c.adult, c.guardianship, c.not_before.val, c.expires.val⟩

def absCaps : dos_consent.legit.Caps → List FdkJudge.CapF
  | .Nil => [] | .Cons c tl => absCap c :: absCaps tl

def absCapsF : dos_consent.legit.CapsFact → FdkJudge.CapsF
  | .Stale => .stale | .Read l => .read (absCaps l)

def absFraud : dos_consent.legit.FraudFact → FdkJudge.FraudF
  | .Stale => .stale | .Read b => .read b

def absRev (r : dos_consent.legit.RevocFact) : FdkJudge.RevF :=
  ⟨r.well_formed, r.stated.val, r.received.val⟩

def absRevs : dos_consent.legit.Revocs → List FdkJudge.RevF
  | .Nil => [] | .Cons r tl => absRev r :: absRevs tl

def absRevsF : dos_consent.legit.RevocsFact → FdkJudge.RevsF
  | .Stale => .stale | .Read l => .read (absRevs l)

def absUses : dos_consent.legit.UsesFact → FdkJudge.UsesF
  | .Stale => .stale | .Read u => .read u.val

def absDis (d : dos_consent.legit.DisavFact) : FdkJudge.DisF :=
  ⟨d.well_formed, d.received.val, d.all, d.names_this⟩

def absDiss : dos_consent.legit.Disavs → List FdkJudge.DisF
  | .Nil => [] | .Cons d tl => absDis d :: absDiss tl

def absDissF : dos_consent.legit.DisavsFact → FdkJudge.DissF
  | .Stale => .stale | .Read l => .read (absDiss l)

/-- The model's view of the Rust facts (field for field; scalars by value). -/
def absFacts (f : RecordFacts) : FdkJudge.Facts :=
  { personMatches := f.person_matches, principal := absPrin f.principal, bound := f.bound,
    manifest := absMFct f.manifest, inalClass := f.inalienable_class, atWill := f.at_will,
    isActor := f.is_actor, perActOnly := f.per_act_only, standing := f.standing,
    issued := f.issued.val, since := f.since.val, upto := f.upto.val, now := f.now.val,
    caps := absCapsF f.caps, id := f.id.map absRef, fraud := absFraud f.fraud,
    revocations := absRevsF f.revocations, uses := absUses f.uses, maxUses := f.max_uses.val,
    disavowals := absDissF f.disavowals }

theorem len_within_spec (since upto cap : Std.I64) (hc : 0 < cap.val) :
    dos_consent.legit.len_within since upto cap = ok (decide (upto.val - since.val ≤ cap.val)) := by
  fdk_unfold dos_consent.legit.len_within
  -- `i64::MAX - cap` cannot overflow (cap > 0); `since + cap` cannot either under the guard.
  first
  | (step as ⟨m, hm⟩
     split
     · simp only [ok.injEq]; apply Bool.eq_iff_iff.2; simp only [decide_eq_true_eq]; scalar_tac
     · step as ⟨s, hs⟩
       simp only [ok.injEq, i64_le_iff]; apply Bool.eq_iff_iff.2; simp only [decide_eq_true_eq]
       scalar_tac)
  | (progress as ⟨m, hm⟩
     split
     · simp only [ok.injEq]; apply Bool.eq_iff_iff.2; simp only [decide_eq_true_eq]; scalar_tac
     · progress as ⟨s, hs⟩
       simp only [ok.injEq, i64_le_iff]; apply Bool.eq_iff_iff.2; simp only [decide_eq_true_eq]
       scalar_tac)

theorem term_rule_spec (standing : Bool) (issued since upto : Std.I64) (max_uses : Std.U64) :
    dos_consent.legit.term_rule standing issued since upto max_uses =
      ok (FdkJudge.termRule standing issued.val since.val upto.val max_uses.val) := by
  fdk_unfold dos_consent.legit.term_rule
  unfold FdkJudge.termRule
  by_cases h1 : since.val < upto.val <;> by_cases h2 : issued.val ≤ since.val <;>
    cases standing <;>
    simp_all [i64_le_iff, i64_lt_iff, u64_le_iff, u64_eq_iff, len_within_spec, not_le, not_lt] <;>
    first | rfl | scalar_tac | (split <;> simp_all) | omega

theorem cap_holds_spec (c : dos_consent.legit.CapFact) (t : Std.I64) :
    dos_consent.legit.cap_holds c t = ok (FdkJudge.capHolds (absCap c) t.val) := by
  fdk_unfold dos_consent.legit.cap_holds
  rcases c with ⟨idp, pe, hu, ad, gu, nb, ex⟩
  unfold FdkJudge.capHolds absCap
  cases idp <;> simp [absIdp] <;> (try rename_i b; cases b) <;>
    simp [i64_le_iff, i64_lt_iff] <;> (try split) <;> simp_all

theorem caps_stale_spec : ∀ (l : dos_consent.legit.Caps),
    dos_consent.legit.caps_stale l = ok (FdkJudge.capsStale (absCaps l))
  | .Nil => by fdk_unfold dos_consent.legit.caps_stale; simp [absCaps, FdkJudge.capsStale]
  | .Cons c tl => by
    have ih := caps_stale_spec tl
    fdk_unfold dos_consent.legit.caps_stale
    rcases c with ⟨idp, pe, hu, ad, gu, nb, ex⟩
    cases idp <;> simp [absCaps, absCap, absIdp, FdkJudge.capsStale, ih]

theorem caps_hold_spec : ∀ (l : dos_consent.legit.Caps) (t : Std.I64),
    dos_consent.legit.caps_hold l t = ok (FdkJudge.capsHold (absCaps l) t.val)
  | .Nil, t => by fdk_unfold dos_consent.legit.caps_hold; simp [absCaps, FdkJudge.capsHold]
  | .Cons c tl, t => by
    have ih := caps_hold_spec tl t
    fdk_unfold dos_consent.legit.caps_hold
    simp only [cap_holds_spec, bind_ok', absCaps, FdkJudge.capsHold]
    cases FdkJudge.capHolds (absCap c) t.val <;> simp [ih]

theorem revocs_verdict_spec : ∀ (l : dos_consent.legit.Revocs) (now : Std.I64),
    dos_consent.legit.revocs_verdict l now =
      ok ((FdkJudge.revs (absRevs l) now.val).map concRef)
  | .Nil, now => by fdk_unfold dos_consent.legit.revocs_verdict; simp [absRevs, FdkJudge.revs]
  | .Cons r tl, now => by
    have ih := revocs_verdict_spec tl now
    fdk_unfold dos_consent.legit.revocs_verdict
    rcases r with ⟨wf, st, rc⟩
    simp only [absRevs, absRev, FdkJudge.revs]
    cases wf
    · simp [concRef]
    · by_cases hlt : st.val < rc.val
      · have hm : max st.val rc.val = rc.val := by omega
        simp [i64_lt_iff, i64_le_iff, hlt, hm, ih, concRef]
      · have hm : max st.val rc.val = st.val := by omega
        simp [i64_lt_iff, i64_le_iff, hlt, hm, ih, concRef]

theorem disavs_verdict_spec : ∀ (l : dos_consent.legit.Disavs) (issued now : Std.I64),
    dos_consent.legit.disavs_verdict l issued now =
      ok ((FdkJudge.diss (absDiss l) issued.val now.val).map concRef)
  | .Nil, issued, now => by
    fdk_unfold dos_consent.legit.disavs_verdict; simp [absDiss, FdkJudge.diss]
  | .Cons d tl, issued, now => by
    have ih := disavs_verdict_spec tl issued now
    fdk_unfold dos_consent.legit.disavs_verdict
    rcases d with ⟨wf, rc, al, nt⟩
    simp only [absDiss, absDis, FdkJudge.diss]
    cases wf
    · simp [concRef]
    · cases al <;> cases nt <;> simp [i64_le_iff, ih, concRef] <;> (try split) <;> simp_all [concRef]

/-- Shared closing tactic for the judge steps: split every `if`/`match` on both sides and let the
    step specs and the abstraction equations decide each branch. -/
macro "fdk_judge_close" : tactic =>
  `(tactic| (repeat' (first | split | simp_all [term_rule_spec, caps_stale_spec, caps_hold_spec, revocs_verdict_spec,
          disavs_verdict_spec, i64_le_iff, i64_lt_iff, u64_le_iff, absReq, absRender, absMF,
          absMFct, absCapsF, absFraud, absRevsF, absUses, absDissF, absPrin, concRef, not_le,
          not_lt, bind_ok', Option.map])))

theorem judge_uses_spec (f : RecordFacts) :
    dos_consent.legit.judge_uses f =
      ok ((match (absFacts f).uses with
        | .stale => some FdkJudge.Ref.SourcesStale
        | .read u =>
          if (absFacts f).maxUses ≤ u then some .UsesExhausted
          else match (absFacts f).disavowals with
            | .stale => some .SourcesStale
            | .read dl => FdkJudge.diss dl (absFacts f).issued (absFacts f).now).map concRef) := by
  fdk_unfold dos_consent.legit.judge_uses
  rcases f with ⟨pm, pr, bd, mf, ic, aw, ia, pao, st, iss, sin, upt, now, caps, id, fr, rv, us, mu, dv⟩
  simp only [absFacts]
  cases us <;> cases dv <;> fdk_judge_close

theorem judge_sources_spec (f : RecordFacts) :
    dos_consent.legit.judge_sources f =
      ok ((match (absFacts f).id with
        | some e => some e
        | none => match (absFacts f).fraud with
          | .stale => some FdkJudge.Ref.SourcesStale
          | .read true => some .FraudVoided
          | .read false => match (absFacts f).revocations with
            | .stale => some .SourcesStale
            | .read rl => match FdkJudge.revs rl (absFacts f).now with
              | some e => some e
              | none => match (absFacts f).uses with
                | .stale => some .SourcesStale
                | .read u =>
                  if (absFacts f).maxUses ≤ u then some .UsesExhausted
                  else match (absFacts f).disavowals with
                    | .stale => some .SourcesStale
                    | .read dl => FdkJudge.diss dl (absFacts f).issued (absFacts f).now).map
        concRef) := by
  fdk_unfold dos_consent.legit.judge_sources
  have hu := judge_uses_spec f
  rcases f with ⟨pm, pr, bd, mf, ic, aw, ia, pao, st, iss, sin, upt, now, caps, id, fr, rv, us, mu, dv⟩
  simp only [absFacts] at hu ⊢
  cases id <;> cases fr <;> cases rv <;> fdk_judge_close

theorem judge_caps_spec (f : RecordFacts) :
    dos_consent.legit.judge_caps f = ok ((FdkJudge.judgeTail (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_caps
  have hs := judge_sources_spec f
  unfold FdkJudge.judgeTail
  rcases f with ⟨pm, pr, bd, mf, ic, aw, ia, pao, st, iss, sin, upt, now, caps, id, fr, rv, us, mu, dv⟩
  simp only [absFacts] at hs ⊢
  cases caps <;> fdk_judge_close

theorem judge_manifest_spec (f : RecordFacts) (m : dos_consent.legit.ManifestFacts) :
    dos_consent.legit.judge_manifest f m =
      ok ((FdkJudge.judgeManifest (absFacts f) (absMF m)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_manifest
  have hc := judge_caps_spec f
  unfold FdkJudge.judgeManifest
  rcases m with ⟨ma, wa, rq, co, di, re⟩
  simp only [absMF]
  cases rq <;> cases re <;> fdk_judge_close

theorem judge_terms_spec (f : RecordFacts) :
    dos_consent.legit.judge_terms f = ok ((FdkJudge.judgeTerms (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_terms
  unfold FdkJudge.judgeTerms
  rcases f with ⟨pm, pr, bd, mf, ic, aw, ia, pao, st, iss, sin, upt, now, caps, id, fr, rv, us, mu, dv⟩
  have hm := fun m => judge_manifest_spec
    ⟨pm, pr, bd, mf, ic, aw, ia, pao, st, iss, sin, upt, now, caps, id, fr, rv, us, mu, dv⟩ m
  simp only [absFacts] at hm ⊢
  cases mf <;> fdk_judge_close

/-- `judge_record` returns (no panic, no divergence) exactly the model judge's answer, for every
    input. -/
theorem judge_record_spec (f : RecordFacts) :
    dos_consent.legit.judge_record f = ok ((FdkJudge.judge (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_record
  have ht := judge_terms_spec f
  unfold FdkJudge.judge FdkJudge.waivesOf
  rcases f with ⟨pm, pr, bd, mf, ic, aw, ia, pao, st, iss, sin, upt, now, caps, id, fr, rv, us, mu, dv⟩
  simp only [absFacts] at ht ⊢
  cases pm <;> cases pr <;> cases bd <;> cases mf <;> fdk_judge_close

/-- Soundness of the class: the class of what the extracted judge returns is the model's. -/
theorem rust_judge_class (f : RecordFacts) :
    ∃ r, dos_consent.legit.judge_record f = ok r ∧
      FdkJudge.classOf (r.map absRef) = FdkJudge.classOf (FdkJudge.judge (absFacts f)) := by
  refine ⟨_, judge_record_spec f, ?_⟩
  rw [Option.map_map]
  congr 1
  cases FdkJudge.judge (absFacts f) <;> simp

/-- E-B7 on the extracted judge: a signed, bound record touching an inalienable right is
    `InalienableRight` whatever every later fact says. -/
theorem rust_judge_waiver (f : RecordFacts) (h1 : f.person_matches = true)
    (h2 : f.principal = .Human true) (h3 : f.bound = true) (h4 : f.manifest ≠ .Stale)
    (h5 : f.inalienable_class = true ∨ f.at_will = false ∨
      FdkJudge.waivesOf (absMFct f.manifest) = true) :
    dos_consent.legit.judge_record f = ok (some .InalienableRight) := by
  rw [judge_record_spec, FdkJudge.judge_waiver (absFacts f) h1 (by simp [absFacts, h2, absPrin]) h3
    (by cases hm : f.manifest <;> simp_all [absFacts, absMFct]) h5]
  rfl

/-- THE RECORD THEOREM. In a Lean world with unique ids, for Rust facts the shell read faithfully
    (`FactsFaithful`: store lookups, Ed25519, SHA-256, renderer, id comparison, attestor count),
    the extracted judge returns (no panic, no divergence) a refusal whose class is
    `FdkSpec.classify`, the Lean meaning of the record. This discharges `ClassifyFaithful` down
    to `FactsFaithful`. -/
theorem rust_judge_classifies (W : CoreV2.CWorld) (hW : FdkJudge.WF W) (rd : FdkSpec.Rd)
    (req : CoreV2.CReq) (n : CoreV2.NeedsV2) (t : Int) (q : Nat × Bool) (c : CoreV2.ConsentV2)
    (f : RecordFacts) (hf : FdkJudge.FactsFaithful W rd req n t q c (absFacts f)) :
    ∃ r, dos_consent.legit.judge_record f = ok r ∧
      FdkJudge.classOf (r.map absRef) = FdkSpec.classify W rd req n t q c := by
  obtain ⟨r, hr, hc⟩ := rust_judge_class f
  refine ⟨r, hr, ?_⟩
  rw [hc]
  unfold FdkJudge.FactsFaithful at hf
  rw [hf]
  exact FdkJudge.judge_bridge W hW rd req n t q c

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

/-- E-F3-1 on the extracted gate: a disavowal wins whatever the person order. -/
theorem witness_disavowal_any_order :
    dos_consent.legit.gate_core false true false true
      (.Cons (.Read (.Cons .Other .Nil)) (.Cons (.Read (.Cons .Disavowed .Nil)) .Nil))
      = ok .DeferDisavowed ∧
    dos_consent.legit.gate_core false true false true
      (.Cons (.Read (.Cons .Disavowed .Nil)) (.Cons (.Read (.Cons .Other .Nil)) .Nil))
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
