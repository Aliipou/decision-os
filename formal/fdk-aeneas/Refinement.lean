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

/-- Total correctness gives the equation form (as in the chain layer, refine-aeneas 87b219a). -/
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
      simp only [absPs, absPS, FdkSpec.anyInal, has_inalienable_spec, has_valid_spec, bind_ok, bind_tc_ok]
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
      simp only [absPs, absPS, FdkSpec.anyStale, has_stale_spec, bind_ok, bind_tc_ok]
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
      simp only [absPs, absPS, FdkSpec.missingRec, has_valid_spec, has_disavowed_spec, bind_ok, bind_tc_ok, ih]
      cases FdkSpec.has .valid (absRecs rs) <;> cases FdkSpec.has .disav (absRecs rs) <;>
        cases FdkSpec.missingRec (absPs tl) <;> simp [concMiss]

/-! ### The gate: total correctness, both directions -/

/-- `gate_core` returns (no panic, no divergence) exactly the spec's outcome, for every input. -/
theorem gate_core_spec (m nk ia cur : Bool) (ps : Persons) :
    dos_consent.legit.gate_core m nk ia cur ps =
      ok (concGO (FdkSpec.gate m nk ia cur (absPs ps))) := by
  fdk_unfold dos_consent.legit.gate_core
  simp only [any_inalienable_spec, any_stale_spec, missing_reason_spec, FdkSpec.missingRec_eq,
    bind_ok, bind_tc_ok]
  unfold FdkSpec.gate
  cases m <;> cases nk <;> cases ia <;> cases cur <;>
    cases FdkSpec.anyInal (absPs ps) <;> cases FdkSpec.anyStale (absPs ps) <;>
    cases FdkSpec.missingReason (absPs ps) <;> simp [concGO, concMiss]

/-- Soundness: whatever `gate_core` returns is the spec's outcome. -/
theorem gate_core_refines (m nk ia cur : Bool) (ps : Persons) (o : GateOutcome)
    (h : dos_consent.legit.gate_core m nk ia cur ps = ok o) :
    absGO o = FdkSpec.gate m nk ia cur (absPs ps) := by
  rw [gate_core_spec] at h
  first
  | (cases h; exact absGO_concGO _)
  | (simp only [ok.injEq] at h; rw [← h]; exact absGO_concGO _)
  | (injection h with h; rw [← h]; exact absGO_concGO _)
  | (simp at h; rw [← h]; exact absGO_concGO _)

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

The generated scalar types are related to the model's `Int`/`Nat` by `.val`. Every comparison is
case-split in the generated (scalar) form and in the model (`.val`) form, which are definitionally
equal, and both are rewritten with `eq_true`/`eq_false`; the no-overflow side conditions of
`len_within` are Aeneas's `I64.sub_spec`/`I64.add_spec` hypotheses, closed by `omega`. -/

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

/-! Field equations of the abstraction (cheap `rfl`s; the proofs below never destructure the
    20-field structure, which is what made `whnf` time out in CI run 51104932955). -/
@[simp] theorem af_personMatches (f : RecordFacts) : (absFacts f).personMatches = f.person_matches := rfl
@[simp] theorem af_principal (f : RecordFacts) : (absFacts f).principal = absPrin f.principal := rfl
@[simp] theorem af_bound (f : RecordFacts) : (absFacts f).bound = f.bound := rfl
@[simp] theorem af_manifest (f : RecordFacts) : (absFacts f).manifest = absMFct f.manifest := rfl
@[simp] theorem af_inalClass (f : RecordFacts) : (absFacts f).inalClass = f.inalienable_class := rfl
@[simp] theorem af_atWill (f : RecordFacts) : (absFacts f).atWill = f.at_will := rfl
@[simp] theorem af_isActor (f : RecordFacts) : (absFacts f).isActor = f.is_actor := rfl
@[simp] theorem af_perActOnly (f : RecordFacts) : (absFacts f).perActOnly = f.per_act_only := rfl
@[simp] theorem af_standing (f : RecordFacts) : (absFacts f).standing = f.standing := rfl
@[simp] theorem af_issued (f : RecordFacts) : (absFacts f).issued = f.issued.val := rfl
@[simp] theorem af_since (f : RecordFacts) : (absFacts f).since = f.since.val := rfl
@[simp] theorem af_upto (f : RecordFacts) : (absFacts f).upto = f.upto.val := rfl
@[simp] theorem af_now (f : RecordFacts) : (absFacts f).now = f.now.val := rfl
@[simp] theorem af_caps (f : RecordFacts) : (absFacts f).caps = absCapsF f.caps := rfl
@[simp] theorem af_id (f : RecordFacts) : (absFacts f).id = f.id.map absRef := rfl
@[simp] theorem af_fraud (f : RecordFacts) : (absFacts f).fraud = absFraud f.fraud := rfl
@[simp] theorem af_revocations (f : RecordFacts) : (absFacts f).revocations = absRevsF f.revocations := rfl
@[simp] theorem af_uses (f : RecordFacts) : (absFacts f).uses = absUses f.uses := rfl
@[simp] theorem af_maxUses (f : RecordFacts) : (absFacts f).maxUses = f.max_uses.val := rfl
@[simp] theorem af_disavowals (f : RecordFacts) : (absFacts f).disavowals = absDissF f.disavowals := rfl

/-! Case lemmas. The proofs below never `cases h : f.field` (Lean's `generalize` rejects that
    motive on these goals: CI run 51165513673) and never destructure the 20-field structure; they
    pick a case with one of these lemmas and rewrite the field with `simp only [h]`. -/
theorem bool_cases (b : Bool) : b = true ∨ b = false := by
  cases b
  · exact Or.inr rfl
  · exact Or.inl rfl

theorem bool_cases_ff (b : Bool) : b = false ∨ b = true := by
  cases b
  · exact Or.inl rfl
  · exact Or.inr rfl

theorem opt_cases {α} (o : Option α) : o = none ∨ ∃ a, o = some a := by
  cases o with
  | none => exact Or.inl rfl
  | some a => exact Or.inr ⟨a, rfl⟩

theorem prin_cases (p : dos_consent.legit.PrincipalFact) :
    p = .Stale ∨ p = .Unknown ∨ p = .NotHuman ∨ ∃ b, p = .Human b := by
  cases p with
  | Stale => exact Or.inl rfl
  | Unknown => exact Or.inr (Or.inl rfl)
  | NotHuman => exact Or.inr (Or.inr (Or.inl rfl))
  | Human b => exact Or.inr (Or.inr (Or.inr ⟨b, rfl⟩))

theorem req_cases (p : dos_consent.legit.RequesterFact) :
    p = .Stale ∨ p = .Unknown ∨ p = .NotHuman ∨ ∃ o, p = .Human o := by
  cases p with
  | Stale => exact Or.inl rfl
  | Unknown => exact Or.inr (Or.inl rfl)
  | NotHuman => exact Or.inr (Or.inr (Or.inl rfl))
  | Human o => exact Or.inr (Or.inr (Or.inr ⟨o, rfl⟩))

theorem render_cases (p : dos_consent.legit.RenderFact) :
    (∃ e, p = .Failed e) ∨ ∃ b, p = .Digest b := by
  cases p with
  | Failed e => exact Or.inl ⟨e, rfl⟩
  | Digest b => exact Or.inr ⟨b, rfl⟩

theorem mf_cases (p : dos_consent.legit.ManifestFact) :
    p = .Stale ∨ p = .Absent ∨ ∃ m, p = .Present m := by
  cases p with
  | Stale => exact Or.inl rfl
  | Absent => exact Or.inr (Or.inl rfl)
  | Present m => exact Or.inr (Or.inr ⟨m, rfl⟩)

theorem capsF_cases (p : dos_consent.legit.CapsFact) : p = .Stale ∨ ∃ l, p = .Read l := by
  cases p with
  | Stale => exact Or.inl rfl
  | Read l => exact Or.inr ⟨l, rfl⟩

theorem fraud_cases (p : dos_consent.legit.FraudFact) : p = .Stale ∨ ∃ b, p = .Read b := by
  cases p with
  | Stale => exact Or.inl rfl
  | Read b => exact Or.inr ⟨b, rfl⟩

theorem revsF_cases (p : dos_consent.legit.RevocsFact) : p = .Stale ∨ ∃ l, p = .Read l := by
  cases p with
  | Stale => exact Or.inl rfl
  | Read l => exact Or.inr ⟨l, rfl⟩

theorem uses_cases (p : dos_consent.legit.UsesFact) : p = .Stale ∨ ∃ u, p = .Read u := by
  cases p with
  | Stale => exact Or.inl rfl
  | Read u => exact Or.inr ⟨u, rfl⟩

theorem dissF_cases (p : dos_consent.legit.DisavsFact) : p = .Stale ∨ ∃ l, p = .Read l := by
  cases p with
  | Stale => exact Or.inl rfl
  | Read l => exact Or.inr ⟨l, rfl⟩

/-- Normalise the literal-valued conditions and binds left after a case has been rewritten. -/
macro "fdk_norm" : tactic =>
  `(tactic| simp only [↓reduceIte, Bool.not_true, Bool.not_false, Bool.false_eq_true,
    Bool.true_or, Bool.false_or, Bool.or_true, Bool.or_false, Bool.true_and, Bool.false_and,
    Bool.and_true, Bool.and_false, decide_true, decide_false, bind_ok, bind_tc_ok,
    Option.map_none, Option.map_some, concRef, eq_self_iff_true, reduceCtorEq,
    true_and, false_and, and_true, and_false, not_true, not_false_eq_true, true_or, false_or,
    or_true, or_false])

/-- Value of a scalar literal / constant (whichever lemma the pinned Aeneas rev offers). -/
macro "fdk_lit" : tactic =>
  `(tactic| first | rfl | (simp; done) | decide | scalar_tac)

theorem i64_max_val : (core.num.I64.MAX).val = 9223372036854775807 := by
  first
  | rfl
  | (simp [core.num.I64.MAX]; done)
  | (simp [core.num.I64.MAX, I64.rMax]; done)
  | decide
  | scalar_tac

theorem i64_bounds (x : Std.I64) : -9223372036854775808 ≤ x.val ∧ x.val ≤ 9223372036854775807 := by
  first
  | (constructor <;> scalar_tac)
  | (have h := IScalar.hBounds x; simp only [IScalarTy.I64_numBits_eq] at h; omega)

/-- `len_within` returns, for a positive cap: the two scalar operations cannot overflow (the
    subtraction because `cap > 0`, the addition because it runs only when `since ≤ MAX - cap`). -/
theorem len_within_spec (since upto cap : Std.I64) (hc : 0 < cap.val) :
    dos_consent.legit.len_within since upto cap = ok (decide (upto.val - since.val ≤ cap.val)) := by
  have hM := i64_max_val
  have hcb := i64_bounds cap
  have hsb := i64_bounds since
  have hub := i64_bounds upto
  obtain ⟨i, hi, hiv⟩ := eq_ok_of_spec (I64.sub_spec (x := core.num.I64.MAX) (y := cap)
    (by first | (rw [hM, I64.min_eq]; omega) | scalar_tac)
    (by first | (rw [hM, I64.max_eq]; omega) | scalar_tac))
  have hiv' : i.val = 9223372036854775807 - cap.val := by rw [← hM]; exact hiv
  fdk_unfold dos_consent.legit.len_within
  simp only [hi, bind_ok, bind_tc_ok]
  by_cases h1 : since > i
  · have h1' : i.val < since.val := h1
    simp only [eq_true h1, ↓reduceIte]
    exact congrArg ok (decide_eq_true (by omega)).symm
  · have h1' : ¬ i.val < since.val := h1
    obtain ⟨j, hj, hjv⟩ := eq_ok_of_spec (I64.add_spec (x := since) (y := cap)
      (by first | (rw [I64.min_eq]; omega) | scalar_tac)
      (by first | (rw [I64.max_eq]; omega) | scalar_tac))
    have hjv' : j.val = since.val + cap.val := hjv
    simp only [eq_false h1, ↓reduceIte, hj, bind_ok, bind_tc_ok]
    by_cases h2 : upto ≤ j
    · have h2' : upto.val ≤ j.val := h2
      rw [decide_eq_true h2, decide_eq_true (by omega)]
    · have h2' : ¬ upto.val ≤ j.val := h2
      rw [decide_eq_false h2, decide_eq_false (by omega)]

theorem term_rule_spec (standing : Bool) (issued since upto : Std.I64) (max_uses : Std.U64) :
    dos_consent.legit.term_rule standing issued since upto max_uses =
      ok (FdkJudge.termRule standing issued.val since.val upto.val max_uses.val) := by
  have hA : (86400000#i64).val = 86400000 := by fdk_lit
  have hS : (7776000000#i64).val = 7776000000 := by fdk_lit
  have h1 : (1#u64).val = 1 := by fdk_lit
  have hK : (1000#u64).val = 1000 := by fdk_lit
  fdk_unfold dos_consent.legit.term_rule
  unfold FdkJudge.termRule
  rw [len_within_spec since upto 86400000#i64 (by rw [hA]; decide),
    len_within_spec since upto 7776000000#i64 (by rw [hS]; decide)]
  simp only [hA, hS]
  by_cases c1 : since >= upto
  · have c1' : ¬ since.val < upto.val := by have : upto.val ≤ since.val := c1; omega
    simp only [eq_true c1, eq_false c1', ↓reduceIte, decide_false, Bool.false_and]
  have c1' : since.val < upto.val := by have : ¬ upto.val ≤ since.val := c1; omega
  simp only [eq_false c1, eq_true c1', ↓reduceIte, decide_true, Bool.true_and]
  by_cases c2 : issued > since
  · have c2' : ¬ issued.val ≤ since.val := by have : since.val < issued.val := c2; omega
    simp only [eq_true c2, eq_false c2', ↓reduceIte, decide_false, Bool.false_and]
  have c2' : issued.val ≤ since.val := by have : ¬ since.val < issued.val := c2; omega
  simp only [eq_false c2, eq_true c2', ↓reduceIte, decide_true, Bool.true_and]
  cases standing
  · simp only [Bool.false_eq_true, ↓reduceIte, bind_ok, bind_tc_ok]
    by_cases c3 : upto.val - since.val ≤ 86400000
    · simp only [eq_true c3, decide_true, ↓reduceIte, Bool.true_and]
      by_cases c4 : max_uses.val = 1
      · have c4' : max_uses = 1#u64 := UScalar.eq_imp _ _ (by rw [c4, h1])
        simp only [eq_true c4, eq_true c4', decide_true]
      · have c4' : ¬ max_uses = 1#u64 := fun h => c4 (by rw [h, h1])
        simp only [eq_false c4, eq_false c4', decide_false]
    · simp only [eq_false c3, decide_false, ↓reduceIte, Bool.false_and, Bool.false_eq_true]
  · simp only [↓reduceIte, bind_ok, bind_tc_ok]
    by_cases c3 : upto.val - since.val ≤ 7776000000
    · simp only [eq_true c3, decide_true, ↓reduceIte, Bool.true_and]
      by_cases c4 : 1 ≤ max_uses.val
      · have c4' : 1#u64 <= max_uses := by show (1#u64).val ≤ max_uses.val; rw [h1]; exact c4
        simp only [eq_true c4, eq_true c4', decide_true, ↓reduceIte, Bool.true_and]
        by_cases c5 : max_uses.val ≤ 1000
        · have c5' : max_uses <= 1000#u64 := by show max_uses.val ≤ (1000#u64).val; rw [hK]; exact c5
          simp only [eq_true c5, eq_true c5', decide_true]
        · have c5' : ¬ max_uses <= 1000#u64 := by
            intro h; have : max_uses.val ≤ (1000#u64).val := h; rw [hK] at this; exact c5 this
          simp only [eq_false c5, eq_false c5', decide_false]
      · have c4' : ¬ 1#u64 <= max_uses := by
          intro h; have : (1#u64).val ≤ max_uses.val := h; rw [h1] at this; exact c4 this
        simp only [eq_false c4, eq_false c4', decide_false, ↓reduceIte, Bool.false_and,
          Bool.and_false]
    · simp only [eq_false c3, decide_false, ↓reduceIte, Bool.false_and, Bool.false_eq_true]

theorem cap_holds_spec (c : dos_consent.legit.CapFact) (t : Std.I64) :
    dos_consent.legit.cap_holds c t = ok (FdkJudge.capHolds (absCap c) t.val) := by
  rcases c with ⟨idp, pe, hu, ad, gu, nb, ex⟩
  fdk_unfold dos_consent.legit.cap_holds
  unfold FdkJudge.capHolds absCap
  cases idp with
  | Stale => simp only [absIdp, reduceCtorEq, decide_false, Bool.false_and]
  | Unknown => simp only [absIdp, reduceCtorEq, decide_false, Bool.false_and]
  | Known b =>
    simp only [absIdp, FdkJudge.IdpF.known.injEq]
    cases b <;> cases pe <;> cases hu <;> cases ad <;> cases gu <;> fdk_norm
    by_cases h1 : nb ≤ t
    · have h1' : nb.val ≤ t.val := h1
      simp only [eq_true h1, eq_true h1', ↓reduceIte, decide_true, Bool.true_and]
      by_cases h2 : t < ex
      · have h2' : t.val < ex.val := h2
        simp only [eq_true h2, eq_true h2', decide_true]
      · have h2' : ¬ t.val < ex.val := h2
        simp only [eq_false h2, eq_false h2', decide_false]
    · have h1' : ¬ nb.val ≤ t.val := h1
      simp only [eq_false h1, eq_false h1', ↓reduceIte, decide_false, Bool.false_and]

theorem caps_stale_spec : ∀ (l : dos_consent.legit.Caps),
    dos_consent.legit.caps_stale l = ok (FdkJudge.capsStale (absCaps l))
  | .Nil => by
    fdk_unfold dos_consent.legit.caps_stale
    first | rfl | (simp only [absCaps, FdkJudge.capsStale]; done) | (simp [absCaps, FdkJudge.capsStale]; done)
  | .Cons c tl => by
    have ih := caps_stale_spec tl
    fdk_unfold dos_consent.legit.caps_stale
    rcases c with ⟨idp, pe, hu, ad, gu, nb, ex⟩
    cases idp <;> simp only [absCaps, absCap, absIdp, FdkJudge.capsStale, reduceCtorEq,
      eq_self_iff_true, decide_true, decide_false, Bool.true_or, Bool.false_or, ih]

theorem caps_hold_spec : ∀ (l : dos_consent.legit.Caps) (t : Std.I64),
    dos_consent.legit.caps_hold l t = ok (FdkJudge.capsHold (absCaps l) t.val)
  | .Nil, t => by
    fdk_unfold dos_consent.legit.caps_hold
    first | rfl | (simp only [absCaps, FdkJudge.capsHold]; done) | (simp [absCaps, FdkJudge.capsHold]; done)
  | .Cons c tl, t => by
    have ih := caps_hold_spec tl t
    fdk_unfold dos_consent.legit.caps_hold
    simp only [cap_holds_spec, bind_ok, bind_tc_ok, absCaps, FdkJudge.capsHold]
    rcases bool_cases (FdkJudge.capHolds (absCap c) t.val) with h | h <;>
      simp only [h, ↓reduceIte, Bool.true_or, Bool.false_or, Bool.false_eq_true, ih]

theorem revocs_verdict_spec : ∀ (l : dos_consent.legit.Revocs) (now : Std.I64),
    dos_consent.legit.revocs_verdict l now =
      ok ((FdkJudge.revs (absRevs l) now.val).map concRef)
  | .Nil, now => by
    fdk_unfold dos_consent.legit.revocs_verdict
    first | rfl | (simp only [absRevs, FdkJudge.revs, Option.map_none]; done) | (simp [absRevs, FdkJudge.revs]; done)
  | .Cons r tl, now => by
    have ih := revocs_verdict_spec tl now
    fdk_unfold dos_consent.legit.revocs_verdict
    rcases r with ⟨wf, st, rc⟩
    simp only [absRevs, absRev, FdkJudge.revs]
    cases wf
    · fdk_norm
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hlt : st < rc
      · have hlt' : st.val < rc.val := hlt
        have hm : max st.val rc.val = rc.val := by omega
        simp only [eq_true hlt, ↓reduceIte, bind_ok, bind_tc_ok, hm]
        by_cases hle : rc <= now
        · have hle' : rc.val ≤ now.val := hle
          simp only [eq_true hle, eq_true hle', ↓reduceIte]; fdk_norm
        · have hle' : ¬ rc.val ≤ now.val := hle
          simp only [eq_false hle, eq_false hle', ↓reduceIte]; exact ih
      · have hlt' : ¬ st.val < rc.val := hlt
        have hm : max st.val rc.val = st.val := by omega
        simp only [eq_false hlt, ↓reduceIte, bind_ok, bind_tc_ok, hm]
        by_cases hle : st <= now
        · have hle' : st.val ≤ now.val := hle
          simp only [eq_true hle, eq_true hle', ↓reduceIte]; fdk_norm
        · have hle' : ¬ st.val ≤ now.val := hle
          simp only [eq_false hle, eq_false hle', ↓reduceIte]; exact ih

theorem disavs_verdict_spec : ∀ (l : dos_consent.legit.Disavs) (issued now : Std.I64),
    dos_consent.legit.disavs_verdict l issued now =
      ok ((FdkJudge.diss (absDiss l) issued.val now.val).map concRef)
  | .Nil, issued, now => by
    fdk_unfold dos_consent.legit.disavs_verdict
    first | rfl | (simp only [absDiss, FdkJudge.diss, Option.map_none]; done) | (simp [absDiss, FdkJudge.diss]; done)
  | .Cons d tl, issued, now => by
    have ih := disavs_verdict_spec tl issued now
    fdk_unfold dos_consent.legit.disavs_verdict
    rcases d with ⟨wf, rc, al, nt⟩
    simp only [absDiss, absDis, FdkJudge.diss]
    cases wf
    · fdk_norm
    · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hr : rc <= now
      · have hr' : rc.val ≤ now.val := hr
        simp only [eq_true hr', true_and]
        cases al
        · simp only [↓reduceIte, Bool.false_eq_true, bind_ok, bind_tc_ok, eq_true hr]
          cases nt
          · simp only [↓reduceIte, Bool.false_eq_true]; exact ih
          · fdk_norm
        · by_cases hi : issued <= rc
          · have hi' : issued.val ≤ rc.val := hi
            simp only [↓reduceIte, bind_ok, bind_tc_ok, eq_true hr, eq_true hi, eq_true hi',
              decide_true]
            fdk_norm
          · have hi' : ¬ issued.val ≤ rc.val := hi
            simp only [↓reduceIte, bind_ok, bind_tc_ok, eq_true hr, eq_false hi, eq_false hi',
              decide_false, Bool.false_eq_true]
            exact ih
      · have hr' : ¬ rc.val ≤ now.val := hr
        simp only [eq_false hr', false_and, ↓reduceIte]
        cases al <;> cases nt <;>
          simp only [↓reduceIte, Bool.false_eq_true, bind_ok, bind_tc_ok, eq_false hr] <;> exact ih

/-! The judge, one generated step at a time; each step unfolds the Rust step and the model step,
    picks the case of only the fields that step reads, and uses the next step's spec. -/

theorem judge_uses_spec (f : RecordFacts) :
    dos_consent.legit.judge_uses f = ok ((FdkJudge.judgeUses (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_uses
  unfold FdkJudge.judgeUses
  simp only [af_uses, af_maxUses, af_disavowals, af_issued, af_now]
  rcases uses_cases f.uses with h | ⟨u, h⟩ <;> simp only [h, absUses]
  · fdk_norm
  by_cases hm : u >= f.max_uses
  · have hm' : f.max_uses.val ≤ u.val := hm
    simp only [eq_true hm, eq_true hm', ↓reduceIte]; fdk_norm
  · have hm' : ¬ f.max_uses.val ≤ u.val := hm
    simp only [eq_false hm, eq_false hm', ↓reduceIte]
    rcases dissF_cases f.disavowals with h | ⟨l, h⟩ <;> simp only [h, absDissF]
    · fdk_norm
    · exact disavs_verdict_spec l f.issued f.now

theorem judge_sources_spec (f : RecordFacts) :
    dos_consent.legit.judge_sources f = ok ((FdkJudge.judgeSources (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_sources
  unfold FdkJudge.judgeSources
  simp only [af_id, af_fraud, af_revocations, af_now]
  rcases opt_cases f.id with h | ⟨e, h⟩ <;> simp only [h, Option.map_none, Option.map_some]
  · rcases fraud_cases f.fraud with h | ⟨b, h⟩ <;> simp only [h, absFraud]
    · fdk_norm
    cases b
    · simp only [Bool.false_eq_true, ↓reduceIte]
      rcases revsF_cases f.revocations with h | ⟨l, h⟩ <;> simp only [h, absRevsF]
      · fdk_norm
      simp only [revocs_verdict_spec, bind_ok, bind_tc_ok]
      rcases opt_cases (FdkJudge.revs (absRevs l) f.now.val) with hv | ⟨e, hv⟩ <;>
        simp only [hv, Option.map_none, Option.map_some]
      · exact judge_uses_spec f
    · fdk_norm
  · simp only [concRef_absRef]

theorem judge_caps_spec (f : RecordFacts) :
    dos_consent.legit.judge_caps f = ok ((FdkJudge.judgeTail (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_caps
  unfold FdkJudge.judgeTail
  simp only [af_caps, af_issued, af_now]
  rcases capsF_cases f.caps with h | ⟨l, h⟩ <;> simp only [h, absCapsF]
  · fdk_norm
  simp only [caps_stale_spec, caps_hold_spec, bind_ok, bind_tc_ok]
  rcases bool_cases (FdkJudge.capsStale (absCaps l)) with hs | hs <;> simp only [hs, ↓reduceIte]
  · fdk_norm
  simp only [Bool.false_eq_true, ↓reduceIte]
  rcases bool_cases (FdkJudge.capsHold (absCaps l) f.issued.val) with h1 | h1 <;>
    simp only [h1, ↓reduceIte, Bool.false_eq_true, Bool.true_and, Bool.false_and]
  · rcases bool_cases (FdkJudge.capsHold (absCaps l) f.now.val) with h2 | h2 <;>
      simp only [h2, ↓reduceIte, Bool.false_eq_true, Bool.not_true, Bool.not_false]
    · exact judge_sources_spec f
    · fdk_norm
  · fdk_norm

theorem judge_manifest_spec (f : RecordFacts) (m : dos_consent.legit.ManifestFacts) :
    dos_consent.legit.judge_manifest f m =
      ok ((FdkJudge.judgeManifest (absFacts f) (absMF m)).map concRef) := by
  rcases m with ⟨mt, wv, rq, cp, da, rd⟩
  fdk_unfold dos_consent.legit.judge_manifest
  unfold FdkJudge.judgeManifest
  simp only [absMF]
  cases mt
  · fdk_norm
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rcases req_cases rq with h | h | h | ⟨o, h⟩ <;> subst h <;> simp only [absReq]
  · fdk_norm
  · fdk_norm
  · fdk_norm
  rcases opt_cases o with h | ⟨e, h⟩ <;> subst h <;> simp only [Option.map_none, Option.map_some]
  · cases cp
    · fdk_norm
    cases da
    · fdk_norm
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rcases render_cases rd with ⟨e, h⟩ | ⟨b, h⟩ <;> subst h <;> simp only [absRender]
    · simp only [Option.map_some, concRef_absRef]
    cases b
    · fdk_norm
    · simp only [↓reduceIte]; exact judge_caps_spec f
  · simp only [Option.map_some, concRef_absRef]

/- The tail of `judge_terms` after the term rule (the same in both `per_act_only` branches);
   unhygienic: it names the hypothesis `f` of the theorem it is used in. -/
set_option hygiene false in
macro "fdk_terms_tail" : tactic =>
  `(tactic| (
    by_cases c1 : f.issued > f.now
    · have c1' : f.now.val < f.issued.val := c1
      simp only [eq_true c1, eq_true c1', decide_true, ↓reduceIte, Bool.or_true]; fdk_norm
    have c1' : ¬ f.now.val < f.issued.val := c1
    simp only [eq_false c1, eq_false c1', decide_false, ↓reduceIte, Bool.or_false,
      Bool.not_true, Bool.false_eq_true]
    by_cases c2 : f.now < f.since
    · have c2' : f.now.val < f.since.val := c2
      simp only [eq_true c2, eq_true c2', ↓reduceIte]; fdk_norm
    have c2' : ¬ f.now.val < f.since.val := c2
    simp only [eq_false c2, eq_false c2', ↓reduceIte]
    by_cases c3 : f.now >= f.upto
    · have c3' : f.upto.val ≤ f.now.val := c3
      simp only [eq_true c3, eq_true c3', ↓reduceIte]; fdk_norm
    have c3' : ¬ f.upto.val ≤ f.now.val := c3
    simp only [eq_false c3, eq_false c3', ↓reduceIte]
    rcases mf_cases f.manifest with h | h | ⟨m, h⟩ <;> simp only [h, absMFct]
    · fdk_norm
    · fdk_norm
    · exact judge_manifest_spec f m))

theorem judge_terms_spec (f : RecordFacts) :
    dos_consent.legit.judge_terms f = ok ((FdkJudge.judgeTerms (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_terms
  unfold FdkJudge.judgeTerms
  simp only [af_isActor, af_perActOnly, af_standing, af_issued, af_since, af_upto, af_now,
    af_maxUses, af_manifest, term_rule_spec, bind_ok, bind_tc_ok]
  rcases bool_cases f.is_actor with ha | ha <;> simp only [ha, ↓reduceIte]
  · fdk_norm
  simp only [Bool.false_eq_true, ↓reduceIte]
  rcases bool_cases (FdkJudge.termRule f.standing f.issued.val f.since.val f.upto.val
    f.max_uses.val) with ht | ht
  · simp only [ht]
    rcases bool_cases f.per_act_only with hp | hp <;> rcases bool_cases f.standing with hs | hs
    · simp only [hp, hs, ↓reduceIte, Bool.and_self]; fdk_norm
    all_goals
      simp only [hp, hs, ↓reduceIte, Bool.and_true, Bool.and_false, Bool.false_and,
        Bool.false_eq_true, Bool.not_true, Bool.false_or]
      fdk_terms_tail
  · simp only [ht]
    rcases bool_cases f.per_act_only with hp | hp <;> rcases bool_cases f.standing with hs | hs
    · simp only [hp, hs, ↓reduceIte, Bool.and_self]; fdk_norm
    all_goals
      simp only [hp, hs, ↓reduceIte, Bool.and_true, Bool.and_false, Bool.false_and,
        Bool.false_eq_true, Bool.not_false, Bool.true_or]
      fdk_norm

/-- `judge_record` returns (no panic, no divergence) exactly the model judge's answer, for every
    input. -/
theorem judge_record_spec (f : RecordFacts) :
    dos_consent.legit.judge_record f = ok ((FdkJudge.judge (absFacts f)).map concRef) := by
  fdk_unfold dos_consent.legit.judge_record
  unfold FdkJudge.judge FdkJudge.waivesOf
  simp only [af_personMatches, af_principal, af_bound, af_manifest, af_inalClass, af_atWill]
  rcases bool_cases_ff f.person_matches with hpm | hpm <;> simp only [hpm]
  · fdk_norm
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rcases prin_cases f.principal with h | h | h | ⟨b, h⟩ <;> simp only [h, absPrin]
  · fdk_norm
  · fdk_norm
  · fdk_norm
  cases b
  · fdk_norm
  simp only [↓reduceIte]
  rcases bool_cases_ff f.bound with hb | hb <;> simp only [hb]
  · fdk_norm
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rcases mf_cases f.manifest with h | h | ⟨m, h⟩ <;> simp only [h, absMFct]
  · fdk_norm
  · rcases bool_cases f.inalienable_class with hi | hi <;>
      rcases bool_cases f.at_will with hw | hw <;>
      simp only [hi, hw, reduceCtorEq, ↓reduceIte, Bool.true_or, Bool.false_or, Bool.or_false,
        Bool.not_true, Bool.not_false, Bool.false_eq_true]
    all_goals first | (fdk_norm; done) | exact judge_terms_spec f
  · rcases m with ⟨mt, wv, rq, cp, da, rd⟩
    simp only [absMF]
    cases mt <;> cases wv <;>
      rcases bool_cases f.inalienable_class with hi | hi <;>
      rcases bool_cases f.at_will with hw | hw <;>
      simp only [hi, hw, reduceCtorEq, ↓reduceIte, Bool.true_or, Bool.false_or, Bool.or_false,
        Bool.or_true, Bool.not_true, Bool.not_false, Bool.false_eq_true, Bool.true_and,
        Bool.false_and, Bool.and_true, Bool.and_false, bind_ok, bind_tc_ok]
    all_goals first | (fdk_norm; done) | exact judge_terms_spec f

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
