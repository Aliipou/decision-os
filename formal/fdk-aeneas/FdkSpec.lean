/-
F3-FDK: the specification of the legitimacy core (`crates/dos-consent/src/legit.rs`) and its link
to Formal Core v2 (`formal/core-v2/CoreV2.lean`, consent v2 block: `decideN`, `decideC`).
Core Lean only (no Mathlib, no Aeneas), so it checks on its own; `Refinement.lean` proves that the
Aeneas extraction of the REAL Rust computes `gate` below.

Layers (status/refine-fdk.md):
  1. `gate` : the decision table of the Rust gate over checked records (`RC`), as the rules read.
     Properties proved on it: DENY absorbs (`gate_deny_absorbing*`), a signed waiver is DENY
     whatever else holds (`gate_waiver_denies`, E-B7), ALLOW iff positive support from every needed
     person (`gate_allow_iff`), stale before missing (`gate_stale_defers`).
  2. Bridge to CoreV2: `classify` is the Lean meaning of `check_record`'s classification (the
     record-level checks are NOT part of this refinement; see `ClassifyFaithful` below). Over the
     world's records, `gate` gives the same verdict as `CoreV2.decideN` (`gate_bridge`), exactly the
     same outcome for ALLOW, DENY and DEFER(stale) (`gate_bridge_allow`, `gate_bridge_deny`,
     `gate_bridge_stale`), and the same DEFER reason except one documented case
     (`reason_discrepancy_witness`: Rust reports the FIRST failing person's reason, Lean reports
     `disavowed` if ANY failing person was disavowed; both are DEFER).
  3. `meetS`: the verdict lattice meet of `dos_core::verdict::meet`; DENY absorbs (E2E-15).
-/
import CoreV2

namespace FdkSpec

/-! ### 1. The gate over checked records -/

/-- The class of one checked record (Rust `legit::RecClass`). -/
inductive RC
  | valid | inal | stale | disav | other
  deriving DecidableEq, Repr

/-- One needed person (Rust `legit::PersonScan`): records not listable, or the checked records. -/
inductive PS
  | unreadable
  | read (rs : List RC)
  deriving DecidableEq, Repr

/-- Rust `legit::Missing`. -/
inductive Miss
  | no | missing | disav
  deriving DecidableEq, Repr

/-- Rust `legit::GateOutcome`. -/
inductive GO
  | allow | denyMalformed | deferNeedsUnknown | denyInal | deferStale | deferMissing | deferDisav
  deriving DecidableEq, Repr

/-- Some record has class `c`. -/
def has (c : RC) : List RC → Bool
  | [] => false
  | x :: tl => if x = c then true else has c tl

/-- Some readable person has a signed waiver of an inalienable right. -/
def anyInal : List PS → Bool
  | [] => false
  | .unreadable :: tl => anyInal tl
  | .read rs :: tl => if has .inal rs then true else anyInal tl

/-- Some person's records could not be listed, or some record could not be judged. -/
def anyStale : List PS → Bool
  | [] => false
  | .unreadable :: _ => true
  | .read rs :: tl => if has .stale rs then true else anyStale tl

/-- Every readable person has a valid record. -/
def allValid : List PS → Bool
  | [] => true
  | .unreadable :: tl => allValid tl
  | .read rs :: tl => has .valid rs && allValid tl

/-- The first readable person without a valid record, and whether a disavowal is why. -/
def firstMissing : List PS → Miss
  | [] => .no
  | .unreadable :: tl => firstMissing tl
  | .read rs :: tl =>
    if has .valid rs then firstMissing tl else if has .disav rs then .disav else .missing

/-- The decision table (Lean `decideC`/`decideN` order, E-B7). -/
def gate (malformed needsKnown inalAction current : Bool) (ps : List PS) : GO :=
  if malformed then .denyMalformed
  else if !needsKnown then .deferNeedsUnknown
  else if inalAction then .denyInal
  else if anyInal ps then .denyInal
  else if !current || anyStale ps then .deferStale
  else match firstMissing ps with
    | .no => .allow
    | .missing => .deferMissing
    | .disav => .deferDisav

/-- The verdict of an outcome (`Refusal::verdict`): 0 ALLOW, 1 DEFER, 2 DENY. -/
def verdictOf : GO → Nat
  | .allow => 0
  | .denyMalformed | .denyInal => 2
  | _ => 1

theorem has_iff (c : RC) : ∀ (rs : List RC), has c rs = true ↔ c ∈ rs
  | [] => by simp [has]
  | x :: tl => by
    by_cases h : x = c
    · subst h; simp [has]
    · rw [has, ite_eq_right h, has_iff c tl, List.mem_cons]
      exact ⟨Or.inr, fun h' => h'.elim (fun e => absurd e.symm h) id⟩

theorem anyInal_iff : ∀ (ps : List PS), anyInal ps = true ↔ ∃ rs, PS.read rs ∈ ps ∧ RC.inal ∈ rs
  | [] => by simp [anyInal]
  | .unreadable :: tl => by
    rw [anyInal, anyInal_iff tl]
    constructor
    · rintro ⟨rs, h1, h2⟩; exact ⟨rs, List.mem_cons_of_mem _ h1, h2⟩
    · rintro ⟨rs, h1, h2⟩
      rcases List.mem_cons.1 h1 with h | h
      · cases h
      · exact ⟨rs, h, h2⟩
  | .read r :: tl => by
    unfold anyInal
    by_cases hr : has .inal r = true
    · simp only [hr, ite_true, true_iff]
      exact ⟨r, List.mem_cons_self .., (has_iff _ _).1 hr⟩
    · simp only [hr, ite_false, Bool.false_eq_true, anyInal_iff tl]
      constructor
      · rintro ⟨rs, h1, h2⟩; exact ⟨rs, List.mem_cons_of_mem _ h1, h2⟩
      · rintro ⟨rs, h1, h2⟩
        rcases List.mem_cons.1 h1 with h | h
        · cases h; exact absurd ((has_iff _ _).2 h2) hr
        · exact ⟨rs, h, h2⟩

theorem allValid_iff : ∀ (ps : List PS), allValid ps = true ↔ ∀ rs, PS.read rs ∈ ps → RC.valid ∈ rs
  | [] => by simp [allValid]
  | .unreadable :: tl => by
    rw [allValid, allValid_iff tl]
    constructor
    · intro h rs hm
      rcases List.mem_cons.1 hm with e | e
      · cases e
      · exact h rs e
    · intro h rs hm; exact h rs (List.mem_cons_of_mem _ hm)
  | .read r :: tl => by
    rw [allValid, Bool.and_eq_true, has_iff, allValid_iff tl]
    constructor
    · rintro ⟨h1, h2⟩ rs hm
      rcases List.mem_cons.1 hm with e | e
      · cases e; exact h1
      · exact h2 rs e
    · intro h; exact ⟨h r (List.mem_cons_self ..), fun rs hm => h rs (List.mem_cons_of_mem _ hm)⟩

theorem firstMissing_no_iff : ∀ (ps : List PS), firstMissing ps = .no ↔ allValid ps = true
  | [] => by simp [firstMissing, allValid]
  | .unreadable :: tl => by rw [firstMissing, allValid, firstMissing_no_iff tl]
  | .read r :: tl => by
    unfold firstMissing allValid
    by_cases h1 : has .valid r = true
    · simp [h1, firstMissing_no_iff tl]
    · by_cases h2 : has .disav r = true <;> simp [h1, h2]

/-- DENY absorbs: an inalienable action or any signed waiver of a readable person is DENY,
    whatever the freshness and whatever every other person's records are. -/
theorem gate_deny_absorbing (cur ia : Bool) (ps : List PS)
    (h : ia = true ∨ anyInal ps = true) : gate false true ia cur ps = .denyInal := by
  unfold gate
  rcases h with h | h <;> simp [h]

/-- E-B7: a record classified `inal` anywhere among the readable persons is DENY, even next to
    valid consents, unreadable persons and stale records. -/
theorem gate_waiver_denies (cur ia : Bool) (ps : List PS) (rs : List RC) (hm : PS.read rs ∈ ps)
    (hi : RC.inal ∈ rs) : gate false true ia cur ps = .denyInal :=
  gate_deny_absorbing cur ia ps (Or.inr ((anyInal_iff ps).2 ⟨rs, hm, hi⟩))

/-- DENY absorbs under composition of scans: adding persons before or after never lifts it. -/
theorem gate_deny_absorbing_append (cur ia : Bool) (ps qs : List PS) (h : anyInal ps = true) :
    gate false true ia cur (qs ++ ps) = .denyInal ∧ gate false true ia cur (ps ++ qs) = .denyInal := by
  obtain ⟨rs, hm, hi⟩ := (anyInal_iff ps).1 h
  exact ⟨gate_waiver_denies cur ia _ rs (List.mem_append_right _ hm) hi,
    gate_waiver_denies cur ia _ rs (List.mem_append_left _ hm) hi⟩

/-- ALLOW only with positive support from every needed person, never by default. -/
theorem gate_allow_iff (m nk ia cur : Bool) (ps : List PS) :
    gate m nk ia cur ps = .allow ↔
      m = false ∧ nk = true ∧ ia = false ∧ anyInal ps = false ∧ cur = true ∧
        anyStale ps = false ∧ allValid ps = true := by
  unfold gate
  cases m <;> cases nk <;> cases ia <;> cases cur <;>
    cases h1 : anyInal ps <;> cases h2 : anyStale ps <;> cases h3 : firstMissing ps <;>
    simp_all [(firstMissing_no_iff ps).symm]

/-- Stale sources are DEFER unless a DENY applies first. -/
theorem gate_stale_defers (cur : Bool) (ps : List PS) (h0 : anyInal ps = false)
    (h : cur = false ∨ anyStale ps = true) : gate false true false cur ps = .deferStale := by
  unfold gate
  rcases h with h | h <;> simp [h, h0]

/-- The gate never answers ALLOW for a person with no record at all (silence is not consent). -/
theorem gate_silence_not_consent (m nk ia cur : Bool) (ps : List PS) (h : PS.read [] ∈ ps) :
    gate m nk ia cur ps ≠ .allow := fun ha => by
  have := ((allValid_iff ps).1 ((gate_allow_iff m nk ia cur ps).1 ha).2.2.2.2.2.2) [] h
  simp at this

/-! Non-vacuity of layer 1: every outcome is reached. -/
theorem gate_witnesses :
    gate false true false true [.read [.other, .valid]] = .allow ∧
    gate false true false true [.read [.valid, .inal]] = .denyInal ∧
    gate false true false false [.read [.valid]] = .deferStale ∧
    gate false true false true [.read [.valid], .unreadable] = .deferStale ∧
    gate false true false true [.read [.other]] = .deferMissing ∧
    gate false true false true [.read [.disav, .other]] = .deferDisav ∧
    gate false true true true [] = .denyInal ∧
    gate false false false true [] = .deferNeedsUnknown ∧
    gate true true false true [] = .denyMalformed := by decide

/-! ### 2. Bridge to CoreV2 (`decideN`, `decideC`) -/

open CoreV2

-- `CoreValid` is a conjunction of fifteen checks (as in CoreV2.lean).
set_option synthInstance.maxSize 8192
set_option synthInstance.maxHeartbeats 1000000

abbrev Rd := CReq → Terms → Manifest → Option Nat

/-- The Lean meaning of `check_record`'s class for record `c` of needed person `q`: a signed
    waiver bound to this request is `inal` (checked right after the signature and binding, before
    anything else can fail), a record valid but for a covering disavowal is `disav`, a valid one
    `valid`, anything else `other`. -/
def classify (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool)
    (c : ConsentV2) : RC :=
  if Signed W q.1 c ∧ BoundTo c req ∧ Touches W c then .inal
  else if CoreValid W rd req n q.1 q.2 c t then (if Disavowed W q.1 c t then .disav else .valid)
  else .other

/-- The records of one needed person, classified. -/
def recsOf (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool) :
    List RC :=
  W.consents.map (classify W rd req n t q)

/-- The scan the Rust gate builds, in the Lean world (every source readable). -/
def scanOf (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) : List PS :=
  (needed n).map (fun q => .read (recsOf W rd req n t q))

/-- The interface the refinement relies on and does NOT prove: Rust `check_record` + `class_of`
    classify each record as `classify` does. Stated so that it is visible; every theorem below that
    talks about Rust takes the scan as an argument and assumes nothing else. -/
def ClassifyFaithful (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int)
    (rustScan : List PS) : Prop :=
  rustScan = scanOf W rd req n t

theorem mem_recsOf_inal {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int}
    {q : Nat × Bool} : RC.inal ∈ recsOf W rd req n t q ↔ InalSigned W req q.1 := by
  unfold recsOf InalSigned
  simp only [List.mem_map]
  constructor
  · rintro ⟨c, hc, he⟩
    refine ⟨c, hc, ?_⟩
    unfold classify at he
    by_cases h1 : Signed W q.1 c ∧ BoundTo c req ∧ Touches W c
    · exact h1
    · rw [ite_eq_right h1] at he
      by_cases h2 : CoreValid W rd req n q.1 q.2 c t
      · rw [ite_eq_left h2] at he
        by_cases h3 : Disavowed W q.1 c t
        · rw [ite_eq_left h3] at he; cases he
        · rw [ite_eq_right h3] at he; cases he
      · rw [ite_eq_right h2] at he; cases he
  · rintro ⟨c, hc, h⟩
    exact ⟨c, hc, by unfold classify; rw [ite_eq_left h]⟩

theorem classify_valid {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int}
    {q : Nat × Bool} {c : ConsentV2} :
    classify W rd req n t q c = .valid ↔ ValidV2 W rd req n q.1 q.2 c t := by
  unfold classify ValidV2
  by_cases h1 : Signed W q.1 c ∧ BoundTo c req ∧ Touches W c
  · rw [ite_eq_left h1]
    constructor
    · intro h; cases h
    · rintro ⟨hc, _⟩; exact absurd h1.2.2 hc.2.2.2.1
  · rw [ite_eq_right h1]
    by_cases h2 : CoreValid W rd req n q.1 q.2 c t
    · rw [ite_eq_left h2]
      by_cases h3 : Disavowed W q.1 c t
      · rw [ite_eq_left h3]; constructor
        · intro h; cases h
        · rintro ⟨_, hd⟩; exact absurd h3 hd
      · rw [ite_eq_right h3]; exact ⟨fun _ => ⟨h2, h3⟩, fun _ => rfl⟩
    · rw [ite_eq_right h2]; constructor
      · intro h; cases h
      · rintro ⟨hc, _⟩; exact absurd hc h2

theorem classify_disav {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int}
    {q : Nat × Bool} {c : ConsentV2} :
    classify W rd req n t q c = .disav ↔
      CoreValid W rd req n q.1 q.2 c t ∧ Disavowed W q.1 c t := by
  unfold classify
  by_cases h1 : Signed W q.1 c ∧ BoundTo c req ∧ Touches W c
  · rw [ite_eq_left h1]
    constructor
    · intro h; cases h
    · rintro ⟨hc, _⟩; exact absurd h1.2.2 hc.2.2.2.1
  · rw [ite_eq_right h1]
    by_cases h2 : CoreValid W rd req n q.1 q.2 c t
    · rw [ite_eq_left h2]
      by_cases h3 : Disavowed W q.1 c t
      · rw [ite_eq_left h3]; exact ⟨fun _ => ⟨h2, h3⟩, fun _ => rfl⟩
      · rw [ite_eq_right h3]; constructor
        · intro h; cases h
        · rintro ⟨_, hd⟩; exact absurd hd h3
    · rw [ite_eq_right h2]; constructor
      · intro h; cases h
      · rintro ⟨hc, _⟩; exact absurd hc h2

theorem classify_ne_stale {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int}
    {q : Nat × Bool} {c : ConsentV2} : classify W rd req n t q c ≠ .stale := by
  unfold classify
  split
  · intro h; cases h
  · split
    · split <;> (intro h; cases h)
    · intro h; cases h

theorem mem_recsOf_valid {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int}
    {q : Nat × Bool} : RC.valid ∈ recsOf W rd req n t q ↔ PersonOK W rd req n q t := by
  unfold recsOf PersonOK
  simp only [List.mem_map]
  exact ⟨fun ⟨c, hc, he⟩ => ⟨c, hc, classify_valid.1 he⟩,
    fun ⟨c, hc, hv⟩ => ⟨c, hc, classify_valid.2 hv⟩⟩

theorem mem_recsOf_disav {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int}
    {q : Nat × Bool} : RC.disav ∈ recsOf W rd req n t q ↔ DisavowedReached W rd req n q t := by
  unfold recsOf DisavowedReached
  simp only [List.mem_map]
  exact ⟨fun ⟨c, hc, he⟩ => ⟨c, hc, classify_disav.1 he⟩,
    fun ⟨c, hc, hv⟩ => ⟨c, hc, classify_disav.2 hv⟩⟩

theorem mem_scanOf {W : CWorld} {rd : Rd} {req : CReq} {n : NeedsV2} {t : Int} {rs : List RC} :
    PS.read rs ∈ scanOf W rd req n t ↔ ∃ q, q ∈ needed n ∧ rs = recsOf W rd req n t q := by
  unfold scanOf
  simp only [List.mem_map, PS.read.injEq]
  exact ⟨fun ⟨q, hq, he⟩ => ⟨q, hq, he.symm⟩, fun ⟨q, hq, he⟩ => ⟨q, hq, he.symm⟩⟩

theorem scanOf_anyInal (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) :
    anyInal (scanOf W rd req n t) = true ↔ ∃ q, q ∈ needed n ∧ InalSigned W req q.1 := by
  rw [anyInal_iff]
  constructor
  · rintro ⟨rs, hm, hi⟩
    obtain ⟨q, hq, rfl⟩ := mem_scanOf.1 hm
    exact ⟨q, hq, mem_recsOf_inal.1 hi⟩
  · rintro ⟨q, hq, hi⟩
    exact ⟨_, mem_scanOf.2 ⟨q, hq, rfl⟩, mem_recsOf_inal.2 hi⟩

theorem scanOf_allValid (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) :
    allValid (scanOf W rd req n t) = true ↔ ∀ q, q ∈ needed n → PersonOK W rd req n q t := by
  rw [allValid_iff]
  constructor
  · intro h q hq; exact mem_recsOf_valid.1 (h _ (mem_scanOf.2 ⟨q, hq, rfl⟩))
  · intro h rs hm
    obtain ⟨q, hq, rfl⟩ := mem_scanOf.1 hm
    exact mem_recsOf_valid.2 (h q hq)

theorem anyStale_map_read (f : Nat × Bool → List RC) (hf : ∀ q, RC.stale ∉ f q) :
    ∀ (l : List (Nat × Bool)), anyStale (l.map (fun q => PS.read (f q))) = false
  | [] => rfl
  | q :: tl => by
    have h : has .stale (f q) = false := by
      cases e : has .stale (f q)
      · rfl
      · exact absurd ((has_iff _ _).1 e) (hf q)
    simp only [List.map_cons, anyStale, h, Bool.false_eq_true, ite_false]
    exact anyStale_map_read f hf tl

theorem scanOf_anyStale (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) :
    anyStale (scanOf W rd req n t) = false := by
  unfold scanOf
  apply anyStale_map_read
  intro q hm
  unfold recsOf at hm
  obtain ⟨c, _, he⟩ := List.mem_map.1 hm
  exact classify_ne_stale he

/-- The first failing person of the Rust scan is a failing person of the Lean rule, and the
    reason `disav` comes from a disavowal that Lean's `DisavowedReached` sees. -/
theorem firstMissing_map_read (f : Nat × Bool → List RC) :
    ∀ (l : List (Nat × Bool)),
      (firstMissing (l.map (fun q => PS.read (f q))) = .disav →
        ∃ q, q ∈ l ∧ RC.valid ∉ f q ∧ RC.disav ∈ f q) ∧
      (firstMissing (l.map (fun q => PS.read (f q))) = .missing →
        ∃ q, q ∈ l ∧ RC.valid ∉ f q ∧ RC.disav ∉ f q)
  | [] => by simp [firstMissing]
  | q :: tl => by
    have ih := firstMissing_map_read f tl
    simp only [List.map_cons, firstMissing]
    by_cases h1 : has .valid (f q) = true
    · rw [ite_eq_left h1]
      exact ⟨fun h => let ⟨x, hx, h'⟩ := ih.1 h; ⟨x, List.mem_cons_of_mem _ hx, h'⟩,
        fun h => let ⟨x, hx, h'⟩ := ih.2 h; ⟨x, List.mem_cons_of_mem _ hx, h'⟩⟩
    · have hv : RC.valid ∉ f q := fun hm => h1 ((has_iff _ _).2 hm)
      rw [ite_eq_right h1]
      by_cases h2 : has .disav (f q) = true
      · rw [ite_eq_left h2]
        exact ⟨fun _ => ⟨q, List.mem_cons_self .., hv, (has_iff _ _).1 h2⟩, fun h => by cases h⟩
      · rw [ite_eq_right h2]
        exact ⟨(fun h => by cases h),
          fun _ => ⟨q, List.mem_cons_self .., hv, fun hm => h2 ((has_iff _ _).2 hm)⟩⟩

/-- If NO failing person is disavowed, the first failing one is not either. -/
theorem firstMissing_map_read_not_disav (f : Nat × Bool → List RC) :
    ∀ (l : List (Nat × Bool)), (∀ q, q ∈ l → RC.valid ∉ f q → RC.disav ∉ f q) →
      firstMissing (l.map (fun q => PS.read (f q))) ≠ .disav
  | [] => by simp [firstMissing]
  | q :: tl => by
    intro h
    have ih := firstMissing_map_read_not_disav f tl
      (fun x hx => h x (List.mem_cons_of_mem _ hx))
    simp only [List.map_cons, firstMissing]
    by_cases h1 : has .valid (f q) = true
    · rw [ite_eq_left h1]; exact ih
    · have hv : RC.valid ∉ f q := fun hm => h1 ((has_iff _ _).2 hm)
      have hd := h q (List.mem_cons_self ..) hv
      have h2 : ¬ has .disav (f q) = true := fun e => hd ((has_iff _ _).1 e)
      rw [ite_eq_right h1, ite_eq_right h2]
      intro e; cases e

/-- Lean's outcome type, with the two DEFER reasons that the Rust order may name differently
    merged (`coarse`). -/
def toCOut : GO → COut
  | .allow => .allow
  | .denyMalformed => .deny .needsUnknown  -- unreachable from the bridge (Lean has no malformed)
  | .deferNeedsUnknown => .defer .needsUnknown
  | .denyInal => .deny .inalienable
  | .deferStale => .defer .stale
  | .deferMissing => .defer .missing
  | .deferDisav => .defer .disavowed

def coarse : COut → COut
  | .defer .disavowed => .defer .missing
  | o => o

/-- The Rust gate's inputs in a Lean world. -/
def gateN (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) : GO :=
  gate false true (decide (n.rclass = .inalienable)) W.current (scanOf W rd req n t)

/-- `gateN` in the shape of `decideN`: the same conditions in the same order. -/
theorem gateN_eq (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) :
    gateN W rd req n t =
      if n.rclass = .inalienable then .denyInal
      else if ∃ q, q ∈ needed n ∧ InalSigned W req q.1 then .denyInal
      else if W.current = false then .deferStale
      else if ∀ q, q ∈ needed n → PersonOK W rd req n q t then .allow
      else if firstMissing (scanOf W rd req n t) = .disav then .deferDisav
      else .deferMissing := by
  have hS := scanOf_anyStale W rd req n t
  have hI := scanOf_anyInal W rd req n t
  have hA := scanOf_allValid W rd req n t
  have hF := firstMissing_no_iff (scanOf W rd req n t)
  unfold gateN gate
  by_cases r : n.rclass = .inalienable
  · rw [ite_eq_left r]; simp [r]
  rw [ite_eq_right r]
  have r' : decide (n.rclass = .inalienable) = false := decide_eq_false r
  simp only [r', hS, Bool.not_true, Bool.false_eq_true, ite_false, Bool.or_false]
  by_cases i : ∃ q, q ∈ needed n ∧ InalSigned W req q.1
  · rw [ite_eq_left i, ite_eq_left (hI.2 i)]
  rw [ite_eq_right i, ite_eq_right (fun e => i (hI.1 e))]
  cases hc : W.current
  · simp
  simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.true_eq_false]
  by_cases a : ∀ q, q ∈ needed n → PersonOK W rd req n q t
  · rw [ite_eq_left a, hF.2 (hA.2 a)]
  rw [ite_eq_right a]
  have hno : firstMissing (scanOf W rd req n t) ≠ .no := fun e => a (hA.1 (hF.1 e))
  cases e : firstMissing (scanOf W rd req n t)
  · exact absurd e hno
  · simp
  · simp

/-- THE BRIDGE: over the world's records the Rust decision table gives `CoreV2.decideN`'s outcome,
    with the two DEFER reasons `missing` / `disavowed` merged. -/
theorem gate_bridge (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) :
    coarse (toCOut (gateN W rd req n t)) = coarse (decideN W rd req n t) := by
  rw [gateN_eq]
  unfold decideN
  by_cases r : n.rclass = .inalienable
  · rw [ite_eq_left r, ite_eq_left r]; rfl
  rw [ite_eq_right r, ite_eq_right r]
  by_cases i : ∃ q, q ∈ needed n ∧ InalSigned W req q.1
  · rw [ite_eq_left i, ite_eq_left i]; rfl
  rw [ite_eq_right i, ite_eq_right i]
  by_cases c : W.current = false
  · rw [ite_eq_left c, ite_eq_left c]; rfl
  rw [ite_eq_right c, ite_eq_right c]
  by_cases a : ∀ q, q ∈ needed n → PersonOK W rd req n q t
  · rw [ite_eq_left a, ite_eq_left a]; rfl
  rw [ite_eq_right a, ite_eq_right a]
  by_cases d : firstMissing (scanOf W rd req n t) = .disav <;>
    by_cases d' : ∃ q, q ∈ needed n ∧ ¬ PersonOK W rd req n q t ∧ DisavowedReached W rd req n q t <;>
    simp only [d, d', ite_true, ite_false] <;> rfl

/-- Exact for ALLOW, DENY and DEFER(stale); for the other DEFER reasons, Rust `disavowed` implies
    Lean `disavowed`, and Lean `missing` implies Rust `missing`. -/
theorem gate_bridge_exact (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) :
    (gateN W rd req n t = .allow ↔ decideN W rd req n t = .allow) ∧
    (gateN W rd req n t = .denyInal ↔ decideN W rd req n t = .deny .inalienable) ∧
    (gateN W rd req n t = .deferStale ↔ decideN W rd req n t = .defer .stale) ∧
    (gateN W rd req n t = .deferDisav → decideN W rd req n t = .defer .disavowed) ∧
    (decideN W rd req n t = .defer .missing → gateN W rd req n t = .deferMissing) := by
  have hFm := firstMissing_map_read (recsOf W rd req n t) (needed n)
  have hD : firstMissing (scanOf W rd req n t) = .disav →
      ∃ q, q ∈ needed n ∧ ¬ PersonOK W rd req n q t ∧ DisavowedReached W rd req n q t := by
    intro e
    obtain ⟨q, hq, hv, hd⟩ := hFm.1 e
    exact ⟨q, hq, fun hp => hv (mem_recsOf_valid.2 hp), mem_recsOf_disav.1 hd⟩
  rw [gateN_eq]
  unfold decideN
  by_cases r : n.rclass = .inalienable
  · rw [ite_eq_left r, ite_eq_left r]; decide
  rw [ite_eq_right r, ite_eq_right r]
  by_cases i : ∃ q, q ∈ needed n ∧ InalSigned W req q.1
  · rw [ite_eq_left i, ite_eq_left i]; decide
  rw [ite_eq_right i, ite_eq_right i]
  by_cases c : W.current = false
  · rw [ite_eq_left c, ite_eq_left c]; decide
  rw [ite_eq_right c, ite_eq_right c]
  by_cases a : ∀ q, q ∈ needed n → PersonOK W rd req n q t
  · rw [ite_eq_left a, ite_eq_left a]; decide
  rw [ite_eq_right a, ite_eq_right a]
  by_cases d : firstMissing (scanOf W rd req n t) = .disav
  · have d' := hD d
    rw [ite_eq_left d, ite_eq_left d']; decide
  · rw [ite_eq_right d]
    by_cases d' : ∃ q, q ∈ needed n ∧ ¬ PersonOK W rd req n q t ∧ DisavowedReached W rd req n q t
    · rw [ite_eq_left d']; decide
    · rw [ite_eq_right d']; decide

/-- The consent gate with unknown requirements (`decideC`): the Rust gate gets `needs_known =
    false` and no scan. -/
def gateC (W : CWorld) (rd : Rd) (req : CReq) (n : Option NeedsV2) (t : Int) : GO :=
  match n with
  | none => gate false false false false []
  | some n => gateN W rd req n t

theorem gateC_bridge (W : CWorld) (rd : Rd) (req : CReq) (n : Option NeedsV2) (t : Int) :
    coarse (toCOut (gateC W rd req n t)) = coarse (decideC W rd req n t) := by
  cases n with
  | none => rfl
  | some n => exact gate_bridge W rd req n t

/-- The one place the Rust order and the Lean rule name a different DEFER reason: person 3
    (first) has no record and person 2's consent is voided by a disavowal. Rust: the FIRST failing
    person, `missing`; Lean: ANY failing person disavowed, `disavowed`. Both are DEFER. Escalated
    (ESCALATION.md, E-F3-1); the bridge above is stated modulo exactly this. -/
theorem reason_discrepancy_witness :
    gateN { worldW with disavs := [⟨2, true, 0, 40⟩] } rdW reqW { needsW with affected := [3, 2] } 50
        = .deferMissing ∧
      decideN { worldW with disavs := [⟨2, true, 0, 40⟩] } rdW reqW
        { needsW with affected := [3, 2] } 50 = .defer .disavowed := by decide

/-! Non-vacuity of the bridge: the hypotheses-free bridge is met by concrete worlds with each
    outcome (the CoreV2 vectors). -/
theorem bridge_witnesses :
    gateN worldW rdW reqW needsW 50 = .allow ∧
    gateN { worldW with consents := [conW, { conW with rclass := .inalienable }] } rdW reqW needsW 50
      = .denyInal ∧
    gateN { worldW with current := false, consents := [{ conW with atWill := false }] } rdW reqW
      needsW 50 = .denyInal ∧
    gateN { worldW with current := false } rdW reqW needsW 50 = .deferStale ∧
    gateN worldW rdW reqW needsW 100 = .deferMissing ∧
    gateN { worldW with disavs := [⟨2, true, 0, 40⟩] } rdW reqW needsW 50 = .deferDisav := by
  decide

/-! ### 3. The verdict lattice (`dos_core::verdict::meet`, E2E-15) -/

/-- Rust `Verdict`, least to most restrictive. -/
inductive V
  | allow | limit | contain | defer | deny
  deriving DecidableEq, Repr

def rankS : V → Nat
  | .allow => 0 | .limit => 1 | .contain => 2 | .defer => 3 | .deny => 4

def meetS (a b : V) : V := if rankS a ≥ rankS b then a else b

def permittingS : V → Bool
  | .allow | .limit | .contain => true
  | _ => false

theorem meetS_deny_absorbing (a : V) : meetS .deny a = .deny ∧ meetS a .deny = .deny := by
  cases a <;> decide

theorem meetS_allow_identity (a : V) : meetS .allow a = a ∧ meetS a .allow = a := by
  cases a <;> decide

theorem meetS_no_amplify (a b : V) (h : permittingS (meetS a b) = true) :
    permittingS a = true ∧ permittingS b = true := by
  revert h; cases a <;> cases b <;> decide

theorem meetS_comm_assoc (a b c : V) : meetS a b = meetS b a ∧ meetS (meetS a b) c = meetS a (meetS b c) := by
  cases a <;> cases b <;> cases c <;> decide

/-- A fold of meets (Rust `compose_with`) containing DENY anywhere is DENY. -/
theorem foldl_meetS_deny : ∀ (acc : V) (l : List V), (acc = .deny ∨ V.deny ∈ l) →
    l.foldl meetS acc = .deny
  | acc, [], h => by
    rcases h with h | h
    · exact h
    · cases h
  | acc, x :: tl, h => by
    simp only [List.foldl_cons]
    apply foldl_meetS_deny
    rcases h with h | h
    · left; subst h; exact (meetS_deny_absorbing x).1
    · rcases List.mem_cons.1 h with e | e
      · left; subst e; exact (meetS_deny_absorbing acc).2
      · exact Or.inr e

end FdkSpec
