/-
F3-FDK, E-F3-2: the record judge (`crates/dos-consent/src/legit.rs`, `judge_record`).

`gate::check_record` is `judge_record(record_facts(..))`. `record_facts` only reads: store lookups,
Ed25519 verification, SHA-256 digests and ids, the renderer, identifier equality, the k-of-n
attestor count. It applies no rule. `judge_record` applies every rule of `ValidV2`, in the Rust
order. `Refinement.lean` proves that the Aeneas extraction of `judge_record` computes `judge` below.

This file proves, in core Lean:
  * `judge_classes`: on facts with nothing stale and no forwarded refusal that names a class
    (`Nice`), the class of the judge's answer is the three-way table of `FdkSpec.classify`;
  * `judge_bridge`: on the facts a Lean world gives (`factsOf`), with unique principal and
    manifest ids (`WF`), the class of the judge's answer IS `FdkSpec.classify`.
So `FdkSpec.ClassifyFaithful` reduces to `FactsFaithful` below: each fact is read correctly.
-/
import FdkSpec

namespace FdkJudge

open CoreV2 FdkSpec

/-- Rust `dos_consent::error::Refusal`, constructor for constructor. -/
inductive Ref
  | MalformedRequest | InalienableRight | NeedsUnknown | SourcesStale | ConsentMissing
  | ConsentDisavowed | BadSignature | UnknownPerson | PrincipalNotHuman | PersonIsActor
  | NoCapacity | BindingMismatch | RenderingMismatch | Illegible | ManifestMissing
  | ManifestMismatch | ManifestUnsigned | DisclosureIncomplete | DisclosureOmitted | TermInvalid
  | NotYetValid | Expired | StandingNotAllowed | UsesExhausted | Revoked | FraudVoided
  deriving DecidableEq, Repr

inductive PrincipalF
  | stale | unknown | notHuman | human (sigOk : Bool)
  deriving DecidableEq, Repr

inductive RequesterF
  | stale | unknown | notHuman | human (err : Option Ref)
  deriving DecidableEq, Repr

inductive RenderF
  | failed (e : Ref) | digest (eq : Bool)
  deriving DecidableEq, Repr

structure ManifestF where
  matching : Bool
  waives : Bool
  requester : RequesterF
  complete : Bool
  disclosesAll : Bool
  render : RenderF
  deriving DecidableEq, Repr

inductive ManifestFct
  | stale | absent | present (m : ManifestF)
  deriving DecidableEq, Repr

inductive IdpF
  | stale | unknown | known (ok : Bool)
  deriving DecidableEq, Repr

structure CapF where
  idp : IdpF
  personEq : Bool
  human : Bool
  adult : Bool
  guardianship : Bool
  nb : Int
  exp : Int
  deriving DecidableEq, Repr

inductive CapsF
  | stale | read (l : List CapF)
  deriving DecidableEq, Repr

inductive FraudF
  | stale | read (b : Bool)
  deriving DecidableEq, Repr

structure RevF where
  wf : Bool
  stated : Int
  received : Int
  deriving DecidableEq, Repr

inductive RevsF
  | stale | read (l : List RevF)
  deriving DecidableEq, Repr

inductive UsesF
  | stale | read (u : Nat)
  deriving DecidableEq, Repr

structure DisF where
  wf : Bool
  received : Int
  all : Bool
  namesThis : Bool
  deriving DecidableEq, Repr

inductive DissF
  | stale | read (l : List DisF)
  deriving DecidableEq, Repr

/-- Rust `legit::RecordFacts`. -/
structure Facts where
  personMatches : Bool
  principal : PrincipalF
  bound : Bool
  manifest : ManifestFct
  inalClass : Bool
  atWill : Bool
  isActor : Bool
  perActOnly : Bool
  standing : Bool
  issued : Int
  since : Int
  upto : Int
  now : Int
  caps : CapsF
  id : Option Ref
  fraud : FraudF
  revocations : RevsF
  uses : UsesF
  maxUses : Nat
  disavowals : DissF
  deriving DecidableEq, Repr

/-! ### The judge, as `legit.rs` reads -/

/-- Rust `legit::term_rule` (Lean `TermOK`). -/
def termRule (standing : Bool) (issued since upto : Int) (maxUses : Nat) : Bool :=
  decide (since < upto) && decide (issued ≤ since) &&
    (if standing then
      decide (upto - since ≤ 7776000000) && decide (1 ≤ maxUses) && decide (maxUses ≤ 1000)
    else decide (upto - since ≤ 86400000) && decide (maxUses = 1))

def capHolds (c : CapF) (t : Int) : Bool :=
  decide (c.idp = .known true) && c.personEq && c.human && c.adult && !c.guardianship &&
    decide (c.nb ≤ t) && decide (t < c.exp)

def capsStale : List CapF → Bool
  | [] => false
  | c :: tl => decide (c.idp = .stale) || capsStale tl

def capsHold : List CapF → Int → Bool
  | [], _ => false
  | c :: tl, t => capHolds c t || capsHold tl t

def revs : List RevF → Int → Option Ref
  | [], _ => none
  | r :: tl, now =>
    if !r.wf then some .SourcesStale
    else if max r.stated r.received ≤ now then some .Revoked
    else revs tl now

def diss : List DisF → Int → Int → Option Ref
  | [], _, _ => none
  | d :: tl, issued, now =>
    if !d.wf then some .SourcesStale
    else if d.received ≤ now ∧ (if d.all then issued ≤ d.received else d.namesThis = true) then
      some .ConsentDisavowed
    else diss tl issued now

/-- Rust `legit::judge_uses`. -/
def judgeUses (f : Facts) : Option Ref :=
  match f.uses with
  | .stale => some .SourcesStale
  | .read u =>
    if f.maxUses ≤ u then some .UsesExhausted
    else match f.disavowals with
      | .stale => some .SourcesStale
      | .read dl => diss dl f.issued f.now

/-- Rust `legit::judge_sources`. -/
def judgeSources (f : Facts) : Option Ref :=
  match f.id with
  | some e => some e
  | none => match f.fraud with
    | .stale => some .SourcesStale
    | .read true => some .FraudVoided
    | .read false => match f.revocations with
      | .stale => some .SourcesStale
      | .read rl => match revs rl f.now with
        | some e => some e
        | none => judgeUses f

/-- Rust `legit::judge_caps`. -/
def judgeTail (f : Facts) : Option Ref :=
  match f.caps with
  | .stale => some .SourcesStale
  | .read l =>
    if capsStale l then some .SourcesStale
    else if !(capsHold l f.issued && capsHold l f.now) then some .NoCapacity
    else judgeSources f

def judgeManifest (f : Facts) (m : ManifestF) : Option Ref :=
  if !m.matching then some .ManifestMismatch
  else match m.requester with
  | .stale => some .SourcesStale
  | .unknown => some .ManifestUnsigned
  | .notHuman => some .ManifestUnsigned
  | .human (some e) => some e
  | .human none =>
    if !m.complete then some .DisclosureIncomplete
    else if !m.disclosesAll then some .DisclosureOmitted
    else match m.render with
    | .failed e => some e
    | .digest false => some .RenderingMismatch
    | .digest true => judgeTail f

def waivesOf : ManifestFct → Bool
  | .present m => m.matching && m.waives
  | _ => false

/-- The checks after the signature, binding and waiver, before the manifest. -/
def judgeTerms (f : Facts) : Option Ref :=
  if f.isActor then some .PersonIsActor
  else if f.perActOnly && f.standing then some .StandingNotAllowed
  else if !termRule f.standing f.issued f.since f.upto f.maxUses || decide (f.now < f.issued) then
    some .TermInvalid
  else if f.now < f.since then some .NotYetValid
  else if f.upto ≤ f.now then some .Expired
  else match f.manifest with
    | .present m => judgeManifest f m
    | _ => some .ManifestMissing

/-- Rust `legit::judge_record`: `none` = a valid consent, else why not. -/
def judge (f : Facts) : Option Ref :=
  if !f.personMatches then some .BindingMismatch
  else match f.principal with
  | .stale => some .SourcesStale
  | .unknown => some .UnknownPerson
  | .notHuman => some .PrincipalNotHuman
  | .human false => some .BadSignature
  | .human true =>
    if !f.bound then some .BindingMismatch
    else if f.manifest = .stale then some .SourcesStale
    else if f.inalClass || !f.atWill || waivesOf f.manifest then some .InalienableRight
    else judgeTerms f

/-- Rust `legit::class_of` lifted to the judge's answer. -/
def classOf : Option Ref → RC
  | none => .valid
  | some .InalienableRight => .inal
  | some .SourcesStale => .stale
  | some .ConsentDisavowed => .disav
  | some _ => .other

/-! ### Properties of the judge alone -/

/-- DENY material: a signed, bound record touching an inalienable right is reported as such
    whatever any later check would say (E-B7). -/
theorem judge_waiver (f : Facts) (h1 : f.personMatches = true) (h2 : f.principal = .human true)
    (h3 : f.bound = true) (h4 : f.manifest ≠ .stale)
    (h5 : f.inalClass = true ∨ f.atWill = false ∨ waivesOf f.manifest = true) :
    judge f = some .InalienableRight := by
  unfold judge
  rw [h1, h2, h3]
  simp only [Bool.not_true, Bool.false_eq_true, ite_false, h4]
  rcases h5 with h | h | h <;> simp [h]

/-- A refusal forwarded from a fact names no class: it is an ordinary refusal. -/
def Mundane (e : Ref) : Prop :=
  e ≠ .InalienableRight ∧ e ≠ .SourcesStale ∧ e ≠ .ConsentDisavowed

theorem classOf_mundane {e : Ref} (h : Mundane e) : classOf (some e) = .other := by
  rcases h with ⟨a, b, c⟩
  cases e <;> first | rfl | exact absurd rfl a | exact absurd rfl b | exact absurd rfl c

/-- Nothing is stale and no forwarded refusal names a class. Every Lean world's facts are `Nice`
    (`factsOf_nice`). -/
structure Nice (f : Facts) : Prop where
  principal : f.principal ≠ .stale
  manifest : f.manifest ≠ .stale
  requester : ∀ m, f.manifest = .present m → m.requester ≠ .stale ∧
    (∀ e, m.requester = .human (some e) → Mundane e) ∧ (∀ e, m.render = .failed e → Mundane e)
  caps : ∃ l, f.caps = .read l ∧ capsStale l = false
  id : f.id = none
  fraud : f.fraud ≠ .stale
  revocations : ∃ l, f.revocations = .read l ∧ ∀ r, r ∈ l → r.wf = true
  uses : f.uses ≠ .stale
  disavowals : ∃ l, f.disavowals = .read l ∧ ∀ d, d ∈ l → d.wf = true

theorem revs_wf : ∀ (l : List RevF) (now : Int), (∀ r, r ∈ l → r.wf = true) →
    revs l now = none ∨ revs l now = some .Revoked
  | [], _, _ => Or.inl rfl
  | r :: tl, now, h => by
    unfold revs
    rw [h r (List.mem_cons_self ..)]
    simp only [Bool.not_true, Bool.false_eq_true, ite_false]
    split
    · exact Or.inr rfl
    · exact revs_wf tl now (fun x hx => h x (List.mem_cons_of_mem _ hx))

theorem diss_wf : ∀ (l : List DisF) (issued now : Int), (∀ d, d ∈ l → d.wf = true) →
    diss l issued now = none ∨ diss l issued now = some .ConsentDisavowed
  | [], _, _, _ => Or.inl rfl
  | d :: tl, issued, now, h => by
    unfold diss
    rw [h d (List.mem_cons_self ..)]
    simp only [Bool.not_true, Bool.false_eq_true, ite_false]
    by_cases hc : d.received ≤ now ∧ (if d.all = true then issued ≤ d.received else d.namesThis = true)
    · rw [ite_eq_left hc]; exact Or.inr rfl
    · rw [ite_eq_right hc]; exact diss_wf tl issued now (fun x hx => h x (List.mem_cons_of_mem _ hx))

/-- Every check but the waiver and the disavowal passes (Lean `CoreValid` minus `¬ Touches`). -/
def passRest (f : Facts) : Bool :=
  !f.isActor && !(f.perActOnly && f.standing) &&
    termRule f.standing f.issued f.since f.upto f.maxUses && decide (f.issued ≤ f.now) &&
    decide (f.since ≤ f.now) && decide (f.now < f.upto) &&
    (match f.manifest with
      | .present m => m.matching && decide (m.requester = .human none) && m.complete &&
          m.disclosesAll && decide (m.render = .digest true)
      | _ => false) &&
    (match f.caps with
      | .read l => capsHold l f.issued && capsHold l f.now
      | .stale => false) &&
    decide (f.fraud = .read false) &&
    (match f.revocations with
      | .read rl => decide (revs rl f.now = none)
      | .stale => false) &&
    (match f.uses with
      | .read u => decide (u < f.maxUses)
      | .stale => false)

def disF (f : Facts) : Bool :=
  match f.disavowals with
  | .read dl => decide (diss dl f.issued f.now = some .ConsentDisavowed)
  | .stale => false

def prefixOK (f : Facts) : Bool :=
  f.personMatches && decide (f.principal = .human true) && f.bound

def touchF (f : Facts) : Bool :=
  f.inalClass || !f.atWill || waivesOf f.manifest

theorem judgeTail_class (f : Facts) (hn : Nice f) :
    classOf (judgeTail f) =
      if (match f.caps with
          | .read l => capsHold l f.issued && capsHold l f.now
          | .stale => false) &&
        decide (f.fraud = .read false) &&
        (match f.revocations with
          | .read rl => decide (revs rl f.now = none)
          | .stale => false) &&
        (match f.uses with
          | .read u => decide (u < f.maxUses)
          | .stale => false)
      then (if disF f then .disav else .valid) else .other := by
  obtain ⟨l, hl, hls⟩ := hn.caps
  obtain ⟨rl, hrl, hrw⟩ := hn.revocations
  obtain ⟨dl, hdl, hdw⟩ := hn.disavowals
  unfold judgeTail judgeSources judgeUses disF
  rw [hl, hrl, hdl, hn.id]
  simp only [hls, Bool.false_eq_true, ite_false]
  cases hc : (capsHold l f.issued && capsHold l f.now)
  · simp [classOf]
  simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.true_and]
  cases hf : f.fraud with
  | stale => exact absurd hf hn.fraud
  | read b =>
    cases b
    · simp only [decide_true, Bool.true_and]
      rcases revs_wf rl f.now hrw with hr | hr
      · rw [hr]
        cases hu : f.uses with
        | stale => exact absurd hu hn.uses
        | read u =>
          simp only [decide_true, Bool.true_and]
          by_cases hm : f.maxUses ≤ u
          · rw [ite_eq_left hm]
            have : ¬ u < f.maxUses := by omega
            simp [this, classOf]
          · rw [ite_eq_right hm]
            have : u < f.maxUses := by omega
            simp only [this, decide_true, ite_true]
            rcases diss_wf dl f.issued f.now hdw with hd | hd <;> simp [hd, classOf]
      · rw [hr]; simp [classOf]
    · simp [classOf]

theorem judgeManifest_class (f : Facts) (m : ManifestF) (hn : Nice f)
    (hm : f.manifest = .present m) :
    classOf (judgeManifest f m) =
      if m.matching && decide (m.requester = .human none) && m.complete && m.disclosesAll &&
          decide (m.render = .digest true)
      then classOf (judgeTail f) else .other := by
  obtain ⟨hrs, hre, hrf⟩ := hn.requester m hm
  unfold judgeManifest
  cases hmm : m.matching
  · simp [classOf]
  simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.true_and]
  cases hr : m.requester with
  | stale => exact absurd hr hrs
  | unknown => simp [classOf]
  | notHuman => simp [classOf]
  | human e =>
    cases e with
    | some e => simp [classOf_mundane (hre e hr)]
    | none =>
      simp only [decide_true, Bool.true_and]
      cases hc : m.complete
      · simp [classOf]
      cases hd : m.disclosesAll
      · simp [classOf]
      simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.true_and]
      cases hR : m.render with
      | failed e => simp [classOf_mundane (hrf e hR)]
      | digest b => cases b <;> simp [classOf]

/-- THE JUDGE'S TABLE: on `Nice` facts the class of the judge's answer is `classify`'s
    three-way table: a signed bound waiver is `inal`; else every other check passing gives
    `disav`/`valid` by the disavowal; else `other`. -/
theorem judge_classes (f : Facts) (hn : Nice f) :
    classOf (judge f) =
      if prefixOK f && touchF f then .inal
      else if prefixOK f && !touchF f && passRest f then (if disF f then .disav else .valid)
      else .other := by
  have hT := judgeTail_class f hn
  unfold judge prefixOK touchF
  cases hp : f.personMatches
  · simp [classOf]
  simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.true_and]
  cases hpr : f.principal with
  | stale => exact absurd hpr hn.principal
  | unknown => simp [classOf]
  | notHuman => simp [classOf]
  | human b =>
    cases b
    · simp [classOf]
    simp only [decide_true, Bool.true_and]
    cases hb : f.bound
    · simp [classOf]
    simp only [Bool.not_true, Bool.false_eq_true, ite_false, ite_eq_right hn.manifest]
    cases ht : (f.inalClass || !f.atWill || waivesOf f.manifest)
    · simp only [Bool.false_eq_true, ite_false, Bool.not_false, Bool.true_and]
      unfold judgeTerms passRest
      cases ha : f.isActor
      · simp only [Bool.false_eq_true, ite_false, Bool.not_false, Bool.true_and]
        cases hs : (f.perActOnly && f.standing)
        · simp only [Bool.false_eq_true, ite_false, Bool.not_false, Bool.true_and]
          cases htr : termRule f.standing f.issued f.since f.upto f.maxUses
          · simp [classOf]
          simp only [Bool.not_true, Bool.false_or, Bool.true_and]
          by_cases h1 : f.now < f.issued
          · have : ¬ f.issued ≤ f.now := by omega
            simp [h1, this, classOf]
          have h1' : f.issued ≤ f.now := by omega
          simp only [h1, decide_false, Bool.false_eq_true, ite_false, h1', decide_true,
            Bool.true_and]
          by_cases h2 : f.now < f.since
          · have : ¬ f.since ≤ f.now := by omega
            simp [h2, this, classOf]
          have h2' : f.since ≤ f.now := by omega
          simp only [h2, ite_false, h2', decide_true, Bool.true_and]
          by_cases h3 : f.upto ≤ f.now
          · have : ¬ f.now < f.upto := by omega
            simp [h3, this, classOf]
          have h3' : f.now < f.upto := by omega
          simp only [h3, ite_false, h3', decide_true, Bool.true_and]
          cases hm : f.manifest with
          | stale => exact absurd hm hn.manifest
          | absent => simp [classOf]
          | present m =>
            simp only
            rw [judgeManifest_class f m hn hm, hT]
            by_cases hmb : (m.matching && decide (m.requester = .human none) && m.complete &&
              m.disclosesAll && decide (m.render = .digest true)) = true
            · simp only [hmb, ite_true, Bool.true_and]
            · have hmf : (m.matching && decide (m.requester = .human none) && m.complete &&
                  m.disclosesAll && decide (m.render = .digest true)) = false := by
                cases e : (m.matching && decide (m.requester = .human none) && m.complete &&
                  m.disclosesAll && decide (m.render = .digest true))
                · rfl
                · exact absurd e hmb
              simp only [hmf, Bool.false_eq_true, ite_false, Bool.false_and]
        · simp [classOf]
      · simp [classOf]
    · simp [classOf]

/-! ### The facts a Lean world gives, and the bridge to `FdkSpec.classify` -/

/-- Ids are unique: the registry and the manifest store answer one entry per id. -/
def WF (W : CWorld) : Prop :=
  (W.principals.map (·.id)).Nodup ∧ (W.manifests.map (·.id)).Nodup

def principalF (W : CWorld) (p key : Nat) : PrincipalF :=
  match W.principals.find? (fun e => e.id = p) with
  | none => .unknown
  | some e => if e.kind = .human then .human (decide (e.key = key)) else .notHuman

def requesterF (W : CWorld) (m : Manifest) : RequesterF :=
  match W.principals.find? (fun e => e.id = m.requester) with
  | none => .unknown
  | some e =>
    if e.kind = .human then .human (if e.key = m.signer then none else some .ManifestUnsigned)
    else .notHuman

/-- The manifest facts a Lean world gives (the renderer's failure is reported as a mismatch). -/
def manifestF (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (c : ConsentV2) : ManifestFct :=
  match W.manifests.find? (fun m => m.id = c.manifest) with
  | none => .absent
  | some m => .present
    { matching := decide (m.subject = c.subject)
      waives := m.waives
      requester := requesterF W m
      complete := m.complete
      disclosesAll := decide ((∀ x, x ∈ n.required → x ∈ m.disclosed) ∧
        (n.irreversible = true → irrevRisk ∈ m.disclosed))
      render := match rd req c.terms m with
        | none => .failed .RenderingMismatch
        | some r => .digest (decide (r = c.rendering)) }

def capF (W : CWorld) (p : Nat) (x : CapacityV2) : CapF :=
  { idp := if x.issuer ∈ W.idps then .known true else .unknown
    personEq := decide (x.person = p), human := x.human, adult := x.adult,
    guardianship := x.guardianship, nb := x.nb, exp := x.exp }

/-- The facts the Rust shell reads for record `c` of needed person `q` in a Lean world. -/
def factsOf (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool)
    (c : ConsentV2) : Facts :=
  { personMatches := decide (c.person = q.1)
    principal := principalF W q.1 c.signer
    bound := match c.mode with
      | .act => decide (c.subject = req.fp)
      | .standing => decide (c.subject = req.scope)
    manifest := manifestF W rd req n c
    inalClass := decide (c.rclass = .inalienable)
    atWill := c.atWill
    isActor := decide (q.1 = req.actor)
    perActOnly := q.2
    standing := decide (c.mode = .standing)
    issued := c.issued, since := c.since, upto := c.upto, now := t
    caps := .read (W.capacities.map (capF W q.1))
    id := none
    fraud := .read (decide (FraudEst W c.id))
    revocations := .read ((W.revocs.filter (fun r => r.consent = c.id)).map
      (fun r => ⟨true, r.stated, r.received⟩))
    uses := .read (usesOf W c.id)
    maxUses := c.maxUses
    disavowals := .read ((W.disavs.filter (fun d => d.person = q.1)).map
      (fun d => ⟨true, d.received, d.all, decide (d.consent = c.id)⟩)) }

/-- The one assumption left of `FdkSpec.ClassifyFaithful`: the Rust shell `gate::record_facts`
    reads, for every record, the facts `factsOf` gives (each a store lookup, a signature or digest
    check, the renderer, an identifier comparison or the attestor count; no decision rule). -/
def FactsFaithful (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool)
    (c : ConsentV2) (rustFacts : Facts) : Prop :=
  rustFacts = factsOf W rd req n t q c

/-- `find?` on a list with unique keys finds the one entry with that key. -/
theorem find_unique {α : Type} (key : α → Nat) (P : α → Prop) :
    ∀ (l : List α) (k : Nat), (l.map key).Nodup →
      ((∃ x, x ∈ l ∧ key x = k ∧ P x) ↔
        ∃ x, l.find? (fun y => decide (key y = k)) = some x ∧ P x)
  | [], _, _ => by simp
  | y :: tl, k, hnd => by
    rw [List.map_cons, List.nodup_cons] at hnd
    by_cases hy : key y = k
    · simp only [List.find?_cons, hy, decide_true, Option.some.injEq]
      constructor
      · rintro ⟨x, hx, hk, hp⟩
        rcases List.mem_cons.1 hx with rfl | hx
        · exact ⟨x, rfl, hp⟩
        · have hm : key y ∈ tl.map key := by rw [hy, ← hk]; exact List.mem_map_of_mem hx
          exact absurd hm hnd.1
      · rintro ⟨x, rfl, hp⟩; exact ⟨y, List.mem_cons_self .., hy, hp⟩
    · simp only [List.find?_cons, hy, decide_false]
      rw [← find_unique key P tl k hnd.2]
      constructor
      · rintro ⟨x, hx, hk, hp⟩
        rcases List.mem_cons.1 hx with rfl | hx
        · exact absurd hk hy
        · exact ⟨x, hx, hk, hp⟩
      · rintro ⟨x, hx, hk, hp⟩; exact ⟨x, List.mem_cons_of_mem _ hx, hk, hp⟩

theorem humanKey_iff (W : CWorld) (hW : WF W) (p key : Nat) :
    HumanKey W p key ↔ principalF W p key = .human true := by
  unfold HumanKey principalF
  have := find_unique (·.id) (fun e : PrincipalV2 => e.kind = .human ∧ e.key = key)
    W.principals p hW.1
  try simp only at this
  rw [this]
  cases h : W.principals.find? (fun e => decide (e.id = p)) with
  | none => simp
  | some e =>
    simp only [Option.some.injEq, exists_eq_left']
    by_cases hk : e.kind = .human
    · simp [hk]
    · simp [hk]

theorem requester_iff (W : CWorld) (hW : WF W) (m : Manifest) :
    HumanKey W m.requester m.signer ↔ requesterF W m = .human none := by
  unfold HumanKey requesterF
  have := find_unique (·.id) (fun e : PrincipalV2 => e.kind = .human ∧ e.key = m.signer)
    W.principals m.requester hW.1
  try simp only at this
  rw [this]
  cases h : W.principals.find? (fun e => decide (e.id = m.requester)) with
  | none => simp
  | some e =>
    simp only [Option.some.injEq, exists_eq_left']
    by_cases hk : e.kind = .human
    · by_cases hs : e.key = m.signer <;> simp [hk, hs]
    · simp [hk]

theorem capsHold_iff (W : CWorld) (p : Nat) (t : Int) :
    capsHold (W.capacities.map (capF W p)) t = true ↔ CapAt W p t := by
  unfold CapAt
  induction W.capacities with
  | nil => simp [capsHold]
  | cons x tl ih =>
    simp only [List.map_cons, capsHold, Bool.or_eq_true, ih, List.mem_cons]
    constructor
    · rintro (h | ⟨y, hy, h⟩)
      · refine ⟨x, Or.inl rfl, ?_⟩
        unfold capHolds capF at h
        by_cases hi : x.issuer ∈ W.idps <;> simp_all
      · exact ⟨y, Or.inr hy, h⟩
    · rintro ⟨y, (rfl | hy), h⟩
      · left
        unfold capHolds capF
        simp_all
      · exact Or.inr ⟨y, hy, h⟩

theorem capsStale_of (W : CWorld) (p : Nat) : capsStale (W.capacities.map (capF W p)) = false := by
  induction W.capacities with
  | nil => rfl
  | cons x tl ih =>
    simp only [List.map_cons, capsStale, ih, Bool.or_false]
    unfold capF
    by_cases hi : x.issuer ∈ W.idps <;> simp [hi]

theorem revs_iff (W : CWorld) (id : Nat) (t : Int) :
    revs ((W.revocs.filter (fun r => r.consent = id)).map (fun r => ⟨true, r.stated, r.received⟩))
      t = none ↔ ¬ RevokedAt W id t := by
  unfold RevokedAt effective
  induction W.revocs with
  | nil => simp [revs]
  | cons r tl ih =>
    by_cases hc : r.consent = id
    · simp only [List.filter_cons, hc, decide_true, ite_true, List.map_cons, revs,
        Bool.not_true, Bool.false_eq_true, ite_false, List.mem_cons]
      by_cases he : max r.stated r.received ≤ t
      · simp only [he, ite_true, reduceCtorEq, false_iff, Classical.not_not]
        exact ⟨r, Or.inl rfl, hc, he⟩
      · simp only [he, ite_false, ih]
        constructor
        · rintro hn ⟨x, (rfl | hx), hxc, hxe⟩
          · exact he hxe
          · exact hn ⟨x, hx, hxc, hxe⟩
        · rintro hn ⟨x, hx, hxc, hxe⟩; exact hn ⟨x, Or.inr hx, hxc, hxe⟩
    · simp only [List.filter_cons, hc, decide_false, Bool.false_eq_true, ite_false, ih,
        List.mem_cons]
      constructor
      · rintro hn ⟨x, (rfl | hx), hxc, hxe⟩
        · exact hc hxc
        · exact hn ⟨x, hx, hxc, hxe⟩
      · rintro hn ⟨x, hx, hxc, hxe⟩; exact hn ⟨x, Or.inr hx, hxc, hxe⟩

theorem diss_iff (W : CWorld) (p : Nat) (c : ConsentV2) (t : Int) :
    diss ((W.disavs.filter (fun d => d.person = p)).map
      (fun d => ⟨true, d.received, d.all, decide (d.consent = c.id)⟩)) c.issued t
      = some .ConsentDisavowed ↔ Disavowed W p c t := by
  unfold Disavowed
  induction W.disavs with
  | nil => simp [diss]
  | cons d tl ih =>
    by_cases hp : d.person = p
    · simp only [List.filter_cons, hp, decide_true, ite_true, List.map_cons, diss,
        Bool.not_true, Bool.false_eq_true, ite_false, List.mem_cons]
      have hcov : (d.received ≤ t ∧ (if d.all = true then c.issued ≤ d.received
          else decide (d.consent = c.id) = true)) ↔
          (d.received ≤ t ∧ ((d.all = true ∧ c.issued ≤ d.received) ∨
            (d.all = false ∧ d.consent = c.id))) := by
        cases d.all <;> simp
      by_cases hc : d.received ≤ t ∧ (if d.all = true then c.issued ≤ d.received
          else decide (d.consent = c.id) = true)
      · rw [ite_eq_left hc]
        simp only [true_iff]
        exact ⟨d, Or.inl rfl, hp, (hcov.1 hc).1, (hcov.1 hc).2⟩
      · rw [ite_eq_right hc, ih]
        constructor
        · rintro ⟨x, hx, h⟩; exact ⟨x, Or.inr hx, h⟩
        · rintro ⟨x, (rfl | hx), hxp, hxr, hxa⟩
          · exact absurd (hcov.2 ⟨hxr, hxa⟩) hc
          · exact ⟨x, hx, hxp, hxr, hxa⟩
    · simp only [List.filter_cons, hp, decide_false, Bool.false_eq_true, ite_false, ih,
        List.mem_cons]
      constructor
      · rintro ⟨x, hx, h⟩; exact ⟨x, Or.inr hx, h⟩
      · rintro ⟨x, (rfl | hx), hxp, h⟩
        · exact absurd hxp hp
        · exact ⟨x, hx, hxp, h⟩

theorem termRule_iff (c : ConsentV2) :
    termRule (decide (c.mode = .standing)) c.issued c.since c.upto c.maxUses = true ↔
      TermOK c := by
  unfold termRule TermOK maxActTerm maxStandingTerm maxStandingUses
  cases c.mode <;> simp <;> omega

theorem principalF_ne_stale (W : CWorld) (p key : Nat) : principalF W p key ≠ .stale := by
  unfold principalF
  cases W.principals.find? (fun e => decide (e.id = p)) with
  | none => simp
  | some e => by_cases hk : e.kind = .human <;> simp [hk]

theorem requesterF_ne_stale (W : CWorld) (m : Manifest) : requesterF W m ≠ .stale := by
  unfold requesterF
  cases W.principals.find? (fun e => decide (e.id = m.requester)) with
  | none => simp
  | some e => by_cases hk : e.kind = .human <;> simp [hk]

theorem requesterF_err (W : CWorld) (m : Manifest) (e : Ref)
    (h : requesterF W m = .human (some e)) : e = .ManifestUnsigned := by
  unfold requesterF at h
  cases hf : W.principals.find? (fun e => decide (e.id = m.requester)) with
  | none => simp [hf] at h
  | some x =>
    simp only [hf] at h
    by_cases hk : x.kind = .human
    · by_cases hs : x.key = m.signer
      · simp [hk, hs] at h
      · simp only [hk, hs, ite_true, ite_false, RequesterF.human.injEq, Option.some.injEq] at h
        exact h.symm
    · simp [hk] at h

theorem manifestF_ne_stale (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (c : ConsentV2) :
    manifestF W rd req n c ≠ .stale := by
  unfold manifestF
  cases W.manifests.find? (fun m => decide (m.id = c.manifest)) <;> simp

theorem manifestF_present (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (c : ConsentV2)
    (m : ManifestF) (h : manifestF W rd req n c = .present m) :
    ∃ m0 : Manifest, m.requester = requesterF W m0 ∧
      (∀ e, m.render = .failed e → e = .RenderingMismatch) := by
  unfold manifestF at h
  cases hf : W.manifests.find? (fun m => decide (m.id = c.manifest)) with
  | none => simp [hf] at h
  | some m0 =>
    simp only [hf, ManifestFct.present.injEq] at h
    subst h
    refine ⟨m0, rfl, ?_⟩
    intro e he
    cases hr : rd req c.terms m0 with
    | none => simp only [hr, RenderF.failed.injEq] at he; exact he.symm
    | some r => simp [hr] at he

theorem factsOf_nice (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int)
    (q : Nat × Bool) (c : ConsentV2) : Nice (factsOf W rd req n t q c) where
  principal := principalF_ne_stale W q.1 c.signer
  manifest := manifestF_ne_stale W rd req n c
  requester := by
    intro m hm
    obtain ⟨m0, hr, hf⟩ := manifestF_present W rd req n c m hm
    refine ⟨hr ▸ requesterF_ne_stale W m0, ?_, ?_⟩
    · intro e he
      rw [requesterF_err W m0 e (hr ▸ he)]
      exact ⟨by decide, by decide, by decide⟩
    · intro e he
      rw [hf e he]
      exact ⟨by decide, by decide, by decide⟩
  caps := ⟨_, rfl, capsStale_of W q.1⟩
  id := rfl
  fraud := by intro h; cases h
  revocations := ⟨_, rfl, by
    intro r hr; simp only [List.mem_map] at hr; obtain ⟨_, _, rfl⟩ := hr; rfl⟩
  uses := by intro h; cases h
  disavowals := ⟨_, rfl, by
    intro d hd; simp only [List.mem_map] at hd; obtain ⟨_, _, rfl⟩ := hd; rfl⟩

theorem bound_iff (c : ConsentV2) (req : CReq) :
    (match c.mode with
      | .act => decide (c.subject = req.fp)
      | .standing => decide (c.subject = req.scope)) = true ↔ BoundTo c req := by
  unfold BoundTo
  cases c.mode <;> simp

theorem prefixOK_iff (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int)
    (q : Nat × Bool) (c : ConsentV2) :
    prefixOK (factsOf W rd req n t q c) = true ↔ Signed W q.1 c ∧ BoundTo c req := by
  unfold prefixOK Signed factsOf
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  rw [humanKey_iff W hW, ← bound_iff]

theorem waives_iff (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2) (c : ConsentV2) :
    waivesOf (manifestF W rd req n c) = true ↔
      ∃ m, m ∈ W.manifests ∧ m.id = c.manifest ∧ m.subject = c.subject ∧ m.waives = true := by
  have := find_unique (·.id) (fun m : Manifest => m.subject = c.subject ∧ m.waives = true)
    W.manifests c.manifest hW.2
  try simp only at this
  rw [this]
  unfold manifestF
  cases W.manifests.find? (fun m => decide (m.id = c.manifest)) with
  | none => simp [waivesOf]
  | some m => simp [waivesOf]

theorem touchF_iff (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int)
    (q : Nat × Bool) (c : ConsentV2) :
    touchF (factsOf W rd req n t q c) = true ↔ Touches W c := by
  unfold touchF Touches
  rw [← waives_iff W hW rd req n c]
  unfold factsOf
  simp only [Bool.or_eq_true, decide_eq_true_eq, Bool.not_eq_true', or_assoc]

theorem manifestOK_iff (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2)
    (c : ConsentV2) :
    (match manifestF W rd req n c with
      | .present m => m.matching && decide (m.requester = .human none) && m.complete &&
          m.disclosesAll && decide (m.render = .digest true)
      | _ => false) = true ↔
    (∃ m, m ∈ W.manifests ∧ m.id = c.manifest ∧ m.subject = c.subject ∧
      HumanKey W m.requester m.signer ∧ m.complete = true ∧
      (∀ x, x ∈ n.required → x ∈ m.disclosed) ∧
      (n.irreversible = true → irrevRisk ∈ m.disclosed) ∧
      rd req c.terms m = some c.rendering) := by
  have := find_unique (·.id) (fun m : Manifest => m.subject = c.subject ∧
      HumanKey W m.requester m.signer ∧ m.complete = true ∧
      (∀ x, x ∈ n.required → x ∈ m.disclosed) ∧
      (n.irreversible = true → irrevRisk ∈ m.disclosed) ∧
      rd req c.terms m = some c.rendering) W.manifests c.manifest hW.2
  try simp only at this
  rw [this]
  unfold manifestF
  cases W.manifests.find? (fun m => decide (m.id = c.manifest)) with
  | none => simp
  | some m =>
    simp only [Option.some.injEq, exists_eq_left', requester_iff W hW m]
    have hr : (decide ((match rd req c.terms m with
        | none => RenderF.failed .RenderingMismatch
        | some r => .digest (decide (r = c.rendering))) = .digest true) = true) ↔
        rd req c.terms m = some c.rendering := by
      cases rd req c.terms m <;> simp
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hr ⊢
    rw [hr]
    constructor
    · rintro ⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩; exact ⟨h1, h2, h3, h4.1, h4.2, h5⟩
    · rintro ⟨h1, h2, h3, h4, h5, h6⟩; exact ⟨⟨⟨⟨h1, h2⟩, h3⟩, ⟨h4, h5⟩⟩, h6⟩

theorem passRest_iff (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int)
    (q : Nat × Bool) (c : ConsentV2) :
    passRest (factsOf W rd req n t q c) = true ↔
      q.1 ≠ req.actor ∧ (q.2 = true → c.mode = .act) ∧ TermOK c ∧ c.issued ≤ t ∧ c.since ≤ t ∧
        t < c.upto ∧
        (∃ m, m ∈ W.manifests ∧ m.id = c.manifest ∧ m.subject = c.subject ∧
          HumanKey W m.requester m.signer ∧ m.complete = true ∧
          (∀ x, x ∈ n.required → x ∈ m.disclosed) ∧
          (n.irreversible = true → irrevRisk ∈ m.disclosed) ∧
          rd req c.terms m = some c.rendering) ∧
        CapAt W q.1 c.issued ∧ CapAt W q.1 t ∧ ¬ FraudEst W c.id ∧ ¬ RevokedAt W c.id t ∧
        usesOf W c.id < c.maxUses := by
  have hm := manifestOK_iff W hW rd req n c
  have hc1 := capsHold_iff W q.1 c.issued
  have hc2 := capsHold_iff W q.1 t
  have hr := revs_iff W c.id t
  have ht := termRule_iff c
  unfold passRest factsOf
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, hm, hc1, hc2, hr, ht,
    FraudF.read.injEq, decide_eq_false_iff_not]
  have hpa : ((q.2 && decide (c.mode = .standing)) = false) ↔ (q.2 = true → c.mode = .act) := by
    cases q.2 <;> cases c.mode <;> simp
  rw [hpa]
  simp only [and_assoc]

theorem disF_iff (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) (q : Nat × Bool)
    (c : ConsentV2) : disF (factsOf W rd req n t q c) = true ↔ Disavowed W q.1 c t := by
  unfold disF factsOf
  simp only [decide_eq_true_eq]
  exact diss_iff W q.1 c t

/-- THE RECORD BRIDGE: in a Lean world with unique ids, the class of the judge's answer on the
    facts the world gives is `FdkSpec.classify`, the Lean meaning of each record. With
    `FactsFaithful`, `FdkSpec.ClassifyFaithful` follows (`classifyFaithful_of_facts`). -/
theorem judge_bridge (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int)
    (q : Nat × Bool) (c : ConsentV2) :
    classOf (judge (factsOf W rd req n t q c)) = classify W rd req n t q c := by
  rw [judge_classes _ (factsOf_nice W rd req n t q c)]
  have hp := prefixOK_iff W hW rd req n t q c
  have ht := touchF_iff W hW rd req n t q c
  have hr := passRest_iff W hW rd req n t q c
  have hd := disF_iff W rd req n t q c
  unfold classify CoreValid
  by_cases h1 : Signed W q.1 c ∧ BoundTo c req ∧ Touches W c
  · have : (prefixOK (factsOf W rd req n t q c) && touchF (factsOf W rd req n t q c)) = true := by
      simp only [Bool.and_eq_true, hp, ht]; exact ⟨⟨h1.1, h1.2.1⟩, h1.2.2⟩
    rw [ite_eq_left this, ite_eq_left h1]
  have hn : ¬ ((prefixOK (factsOf W rd req n t q c) && touchF (factsOf W rd req n t q c)) = true) := by
    simp only [Bool.and_eq_true, hp, ht]; exact fun ⟨⟨a, b⟩, c'⟩ => h1 ⟨a, b, c'⟩
  rw [ite_eq_right hn, ite_eq_right h1]
  have hv : (prefixOK (factsOf W rd req n t q c) && !touchF (factsOf W rd req n t q c) &&
      passRest (factsOf W rd req n t q c)) = true ↔
      (Signed W q.1 c ∧ q.1 ≠ req.actor ∧ BoundTo c req ∧ ¬ Touches W c ∧
        (q.2 = true → c.mode = .act) ∧ TermOK c ∧ c.issued ≤ t ∧ c.since ≤ t ∧ t < c.upto ∧
        (∃ m, m ∈ W.manifests ∧ m.id = c.manifest ∧ m.subject = c.subject ∧
          HumanKey W m.requester m.signer ∧ m.complete = true ∧
          (∀ x, x ∈ n.required → x ∈ m.disclosed) ∧
          (n.irreversible = true → irrevRisk ∈ m.disclosed) ∧
          rd req c.terms m = some c.rendering) ∧
        CapAt W q.1 c.issued ∧ CapAt W q.1 t ∧ ¬ FraudEst W c.id ∧ ¬ RevokedAt W c.id t ∧
        usesOf W c.id < c.maxUses) := by
    simp only [Bool.and_eq_true, Bool.not_eq_true', hp, hr]
    rw [← Bool.not_eq_true, ht]
    constructor
    · rintro ⟨⟨⟨a, b⟩, c'⟩, d, e, f, g, h, i, j, k, l, m, o⟩
      exact ⟨a, d, b, c', e, f, g, h, i, j, k, l, m, o⟩
    · rintro ⟨a, d, b, c', e, f, g, h, i, j, k, l, m, o⟩
      exact ⟨⟨⟨a, b⟩, c'⟩, d, e, f, g, h, i, j, k, l, m, o⟩
  by_cases h2 : (prefixOK (factsOf W rd req n t q c) && !touchF (factsOf W rd req n t q c) &&
      passRest (factsOf W rd req n t q c)) = true
  · rw [ite_eq_left h2, ite_eq_left (hv.1 h2)]
    by_cases h3 : Disavowed W q.1 c t
    · rw [ite_eq_left (hd.2 h3), ite_eq_left h3]
    · have : ¬ disF (factsOf W rd req n t q c) = true := fun e => h3 (hd.1 e)
      rw [ite_eq_right this, ite_eq_right h3]
  · rw [ite_eq_right h2, ite_eq_right (fun e => h2 (hv.2 e))]

/-- The scan the Rust shell builds from judged records: per needed person, the class of the
    judge's answer on each record's facts. -/
def scanOfFacts (W : CWorld) (rd : Rd) (req : CReq) (n : NeedsV2) (t : Int) : List PS :=
  (needed n).map (fun q => .read (W.consents.map (fun c => classOf (judge (factsOf W rd req n t q c)))))

/-- `ClassifyFaithful` holds for the scan built from the judge (with unique ids): the record-level
    assumption of the refinement is now only `FactsFaithful`. -/
theorem classifyFaithful_of_facts (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2)
    (t : Int) : ClassifyFaithful W rd req n t (scanOfFacts W rd req n t) := by
  unfold ClassifyFaithful scanOfFacts scanOf recsOf
  congr 1
  funext q
  congr 1
  apply List.map_congr_left
  intro c _
  exact judge_bridge W hW rd req n t q c

/-- END TO END on the model: the gate over the judged facts of a Lean world with unique ids gives
    exactly `CoreV2.decideN`. -/
theorem judged_gate_is_decideN (W : CWorld) (hW : WF W) (rd : Rd) (req : CReq) (n : NeedsV2)
    (t : Int) :
    toCOut (gate false true (decide (n.rclass = .inalienable)) W.current
      (scanOfFacts W rd req n t)) = decideN W rd req n t := by
  have h := classifyFaithful_of_facts W hW rd req n t
  unfold ClassifyFaithful at h
  rw [h]
  exact gate_bridge W rd req n t

/-! Non-vacuity: every class is reached by the judge on a world's facts, and the judge answers
    each refusal a mutant could confuse. -/
theorem judge_witnesses :
    classOf (judge (factsOf worldW (fun _ _ _ => some 7) reqW needsW 50 (2, false) conW)) =
      classify worldW (fun _ _ _ => some 7) reqW needsW 50 (2, false) conW ∧
    judge (factsOf { worldW with disavs := [⟨2, true, 0, 40⟩] } rdW reqW needsW 50 (2, false) conW)
      = some .ConsentDisavowed ∧
    judge (factsOf worldW rdW reqW needsW 50 (2, false) { conW with atWill := false })
      = some .InalienableRight ∧
    judge (factsOf worldW rdW reqW needsW 50 (2, false) conW) = none ∧
    judge (factsOf worldW rdW reqW needsW 100 (2, false) conW) = some .Expired ∧
    judge (factsOf worldW rdW reqW needsW 50 (2, true) { conW with mode := .standing, subject := reqW.scope })
      = some .StandingNotAllowed := by
  decide

theorem wf_worldW : WF worldW := by unfold WF; decide

end FdkJudge
