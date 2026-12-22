//! The consent gate: does every person whose consent this action needs hold a valid consent?
//!
//! Formal Core v2 4.3 and 4.5 with the consent v2 rule (`spec/consent-v2.md`, Lean
//! `ConsentV2` block of `formal/core-v2/CoreV2.lean`). Order:
//!
//! 1. the action has no fingerprint: DENY(malformed_request);
//! 2. nobody attested whose consent it needs: DEFER(consent_needs_unknown);
//! 3. the action touches an inalienable right: DENY(inalienable_right), whatever is signed;
//! 4. a needed person (affected owners other than the principal; the principal too for an
//!    irreversible action) signed a consent bound to this request that touches an
//!    inalienable right: DENY(inalienable_right), even if a source is unreadable (E-B7);
//! 5. a blocking source is not current or cannot be read: DEFER(consent_sources_stale);
//! 6. a needed person has no valid consent: DEFER(consent_disavowed) if one was disavowed,
//!    else DEFER(consent_missing);
//! 7. otherwise ALLOW, naming the consents relied on.
//!
//! Every record of every needed person is read before any of rules 4 to 7 is applied, so the
//! verdict does not depend on the order of persons or records (an unreadable record of one
//! person is rule 5 whichever person is scanned first).
//!
//! The gate never returns ALLOW for an action that needs nobody's consent and was not asked
//! about: `Needs` with no person and a reversible action is ALLOW of this gate only, which the
//! caller meets with every other verdict (`dos_core::verdict::meet`), so the gate can only
//! lower. Run it again at release time (a pending decision released after a revocation or a
//! disavowal is then DEFER): the decision is a function of the sources at `now_ms`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use dos_core::canon::Value;
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;

use crate::disclosure::{Required, RiskCode, SignedDisclosure};
use crate::error::Refusal;
use crate::legit::{
    CapFact, Caps, CapsFact, DisavFact, Disavs, DisavsFact, FraudFact, GateOutcome, IdpFact,
    ManifestFact, ManifestFacts, PersonScan, Persons, PrincipalFact, RecClass, RecordFacts,
    Records, RenderFact, RequesterFact, RevocFact, Revocs, RevocsFact, UsesFact, class_of,
    gate_core, judge_record, outcome_refusal,
};
use crate::record::{
    Binding, DisavowScope, FraudFinding, PrincipalKind, ReceivedDisavowal, ReceivedRevocation,
    RightClass, SignedCapacity, SignedConsent,
};
use crate::render::{Terms, render};
use crate::request::Canonical;

/// A registry entry for a principal. The duress key is a second key the person keeps out of
/// band (another device, a recovery code); a disavowal or revocation signed by it counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalEntry {
    pub kind: PrincipalKind,
    pub consent_key: [u8; 32],
    pub duress_key: Option<[u8; 32]>,
}

/// The independent fraud attestors (kid, key) and the threshold k.
pub type Attestors = (Vec<(String, [u8; 32])>, usize);

/// Who is who. An error refuses (DEFER).
pub trait Registry {
    fn principal(&self, kid: &str, now_ms: i64) -> Result<Option<PrincipalEntry>, StoreError>;
    /// Key of an identity provider listed in the constitution, or `None`.
    fn identity_provider(&self, kid: &str, now_ms: i64) -> Result<Option<[u8; 32]>, StoreError>;
    /// The independent fraud attestors and the threshold k.
    fn fraud_attestors(&self) -> Result<Attestors, StoreError>;
}

/// The consent service's stores. Every list is complete for its key (the honesty and
/// completeness of blocking sources is an assumption, as in `formal/README.md`); `current`
/// says the answer is fresh for `now_ms`.
pub trait ConsentSources {
    fn current(&self, now_ms: i64) -> Result<bool, StoreError>;
    /// Consents of `person` bound to `fingerprint` (per-act) or `scope` (standing).
    fn consents(
        &self,
        person: &str,
        fingerprint: &str,
        scope: &str,
    ) -> Result<Vec<SignedConsent>, StoreError>;
    fn manifest(&self, digest: &str) -> Result<Option<SignedDisclosure>, StoreError>;
    fn capacities(&self, person: &str) -> Result<Vec<SignedCapacity>, StoreError>;
    fn revocations(&self, consent_id: &str) -> Result<Vec<ReceivedRevocation>, StoreError>;
    fn disavowals(&self, person: &str) -> Result<Vec<ReceivedDisavowal>, StoreError>;
    fn fraud_findings(&self, consent_id: &str) -> Result<Vec<FraudFinding>, StoreError>;
    fn uses(&self, consent_id: &str) -> Result<u64, StoreError>;
}

/// Durable use counter. `try_use` atomically records one use if fewer than `max_uses` were
/// recorded, and returns whether it did. Called after ALLOW and before the effect.
pub trait UseLog {
    /// Records one use of `consent_id` if fewer than `max_uses` are recorded.
    fn try_use(&self, consent_id: &str, max_uses: u64) -> Result<bool, StoreError>;
    /// All or nothing: records one use of every `(consent_id, max_uses)` if each has a use
    /// left, atomically (one lock or one transaction), else records nothing and returns
    /// `false`. A refused call never burns anyone's consent.
    fn try_use_all(&self, uses: &[(&str, u64)]) -> Result<bool, StoreError>;
}

/// Whose consent an action needs, from attested sources (effect typing, ownership registry),
/// never from the request or a model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Needs {
    pub principal: String,
    /// Owners of touched resources. The principal is ignored here.
    pub affected: Vec<String>,
    pub irreversible: bool,
    pub right_class: RightClass,
    /// Disclosures the attested effects require.
    pub required: Vec<Required>,
}

/// A consent the ALLOW relied on; its use must be recorded before the effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reliance {
    pub person: String,
    pub consent_id: String,
    pub max_uses: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentDecision {
    /// `Allow`, `Defer` or `Deny`.
    pub verdict: Verdict,
    /// `None` for ALLOW.
    pub reason: Option<Refusal>,
    /// For a refused person: why their best record was not valid (first record in order).
    pub detail: Option<Refusal>,
    /// Persons who must act (consent asks), only on DEFER(consent_missing/disavowed).
    pub asks: Vec<String>,
    pub relied_on: Vec<Reliance>,
}

impl ConsentDecision {
    fn refuse(r: Refusal, detail: Option<Refusal>, asks: Vec<String>) -> ConsentDecision {
        ConsentDecision {
            verdict: r.verdict(),
            reason: Some(r),
            detail,
            asks,
            relied_on: Vec::new(),
        }
    }

    /// `ALLOW`, or `DEFER(reason)` / `DENY(reason)` with the detail.
    pub fn reason_text(&self) -> String {
        match self.reason {
            None => String::from("consent valid"),
            Some(r) => {
                let mut s = alloc::format!("{}({})", self.verdict.as_str(), r.code());
                if let Some(d) = self.detail {
                    s.push_str(": ");
                    s.push_str(d.code());
                }
                s
            }
        }
    }
}

struct Ctx<'a, R: Registry + ?Sized, S: ConsentSources + ?Sized> {
    req: &'a Canonical,
    needs: &'a Needs,
    reg: &'a R,
    src: &'a S,
    now: i64,
}

fn keys_of(e: &PrincipalEntry) -> Vec<[u8; 32]> {
    let mut v = alloc::vec![e.consent_key];
    if let Some(d) = e.duress_key {
        v.push(d);
    }
    v
}

/// Reads every fact `judge_record` needs about one record of `person`: the sources, and the
/// answers of the opaque functions (Ed25519 verification, SHA-256 digests and ids, the renderer,
/// identifier equality, the term arithmetic). Applies no rule. Returns the consent id too.
fn record_facts<R: Registry + ?Sized, S: ConsentSources + ?Sized>(
    c: &Ctx<'_, R, S>,
    person: &str,
    rec: &SignedConsent,
    per_act_only: bool,
) -> (RecordFacts, Option<String>) {
    let b = &rec.body;
    let t = c.now;
    let entry = c.reg.principal(person, t);
    let principal = match &entry {
        Err(_) => PrincipalFact::Stale,
        Ok(None) => PrincipalFact::Unknown,
        Ok(Some(e)) if e.kind != PrincipalKind::Human => PrincipalFact::NotHuman,
        Ok(Some(e)) => PrincipalFact::Human(rec.verify(&e.consent_key)),
    };
    let bound = match &b.binding {
        Binding::Act { fingerprint } => *fingerprint == c.req.fingerprint,
        Binding::Standing { scope } => *scope == c.req.scope,
    };
    let manifest = match c.src.manifest(&b.manifest) {
        Err(_) => ManifestFact::Stale,
        Ok(None) => ManifestFact::Absent,
        Ok(Some(m)) => {
            let matching = m.body.digest().ok().as_deref() == Some(b.manifest.as_str())
                && m.body.subject == b.binding.subject();
            let requester = if !matching {
                // Never consulted: the judge stops at ManifestMismatch first.
                RequesterFact::Unknown
            } else {
                match c.reg.principal(&m.body.requester, t) {
                    Err(_) => RequesterFact::Stale,
                    Ok(None) => RequesterFact::Unknown,
                    Ok(Some(r)) if r.kind != PrincipalKind::Human => RequesterFact::NotHuman,
                    Ok(Some(r)) => RequesterFact::Human(m.verify(&r.consent_key).err()),
                }
            };
            let irrev = c
                .needs
                .irreversible
                .then_some(Required::Risk(RiskCode::Irreversible));
            let discloses_all = c
                .needs
                .required
                .iter()
                .copied()
                .chain(irrev)
                .all(|r| m.body.discloses(r));
            let render = match render(c.req, &Terms::of(b), &m.body) {
                Err(e) => RenderFact::Failed(e),
                Ok(shown) => RenderFact::Digest(shown.digest == b.rendering),
            };
            ManifestFact::Present(ManifestFacts {
                matching,
                waives: m.body.waives_inalienable(),
                requester,
                complete: m.body.complete,
                discloses_all,
                render,
            })
        }
    };
    let caps = match c.src.capacities(person) {
        Err(_) => CapsFact::Stale,
        Ok(list) => {
            let mut facts: Vec<CapFact> = Vec::new();
            for cap in &list {
                let idp = match c.reg.identity_provider(&cap.body.issuer, t) {
                    Err(_) => IdpFact::Stale,
                    Ok(None) => IdpFact::Unknown,
                    Ok(Some(key)) => IdpFact::Known(cap.verify(&key)),
                };
                facts.push(CapFact {
                    idp,
                    person_eq: cap.body.person == person,
                    human: cap.body.kind == PrincipalKind::Human,
                    adult: cap.body.adult,
                    guardianship: cap.body.guardianship,
                    not_before: cap.body.not_before_ms,
                    expires: cap.body.expires_ms,
                });
                if idp == IdpFact::Stale {
                    break; // a corrupt source: nothing after it can matter
                }
            }
            let mut l = Caps::Nil;
            for f in facts.into_iter().rev() {
                l = Caps::Cons(f, Box::new(l));
            }
            CapsFact::Read(l)
        }
    };
    let id = b.id();
    let keys = match &entry {
        Ok(Some(e)) => keys_of(e),
        _ => Vec::new(),
    };
    let (fraud, revocations, uses, disavowals) = match &id {
        // Never consulted: the judge stops at the id's refusal first.
        Err(_) => (
            FraudFact::Stale,
            RevocsFact::Stale,
            UsesFact::Stale,
            DisavsFact::Stale,
        ),
        Ok(id) => {
            let fraud = match c.reg.fraud_attestors() {
                Err(_) => FraudFact::Stale,
                Ok((attestors, k)) => match c.src.fraud_findings(id) {
                    Err(_) => FraudFact::Stale,
                    Ok(fs) => FraudFact::Read(
                        fs.iter()
                            .any(|f| f.consent_id == *id && f.established(&attestors, k)),
                    ),
                },
            };
            let revocations = match c.src.revocations(id) {
                Err(_) => RevocsFact::Stale,
                Ok(rs) => {
                    let mut l = Revocs::Nil;
                    for r in rs.iter().rev() {
                        let well_formed = r.body.consent_id == *id
                            && r.body.person == person
                            && keys.iter().any(|k| r.verify(k));
                        l = Revocs::Cons(
                            RevocFact {
                                well_formed,
                                stated: r.body.stated_ms,
                                received: r.received_ms,
                            },
                            Box::new(l),
                        );
                    }
                    RevocsFact::Read(l)
                }
            };
            let uses = match c.src.uses(id) {
                Err(_) => UsesFact::Stale,
                Ok(u) => UsesFact::Read(u),
            };
            let disavowals = match c.src.disavowals(person) {
                Err(_) => DisavsFact::Stale,
                Ok(ds) => {
                    let mut l = Disavs::Nil;
                    for d in ds.iter().rev() {
                        let well_formed =
                            d.body.person == person && keys.iter().any(|k| d.verify(k));
                        let (all, names_this) = match &d.body.scope {
                            DisavowScope::All => (true, false),
                            DisavowScope::One(x) => (false, x == id),
                        };
                        l = Disavs::Cons(
                            DisavFact {
                                well_formed,
                                received: d.received_ms,
                                all,
                                names_this,
                            },
                            Box::new(l),
                        );
                    }
                    DisavsFact::Read(l)
                }
            };
            (fraud, revocations, uses, disavowals)
        }
    };
    let facts = RecordFacts {
        person_matches: b.person == person,
        principal,
        bound,
        manifest,
        inalienable_class: b.right_class == RightClass::Inalienable,
        at_will: b.termination.at_will,
        is_actor: person == c.req.actor,
        per_act_only,
        standing: matches!(b.binding, Binding::Standing { .. }),
        issued: b.issued_ms,
        since: b.since_ms,
        upto: b.until_ms,
        now: t,
        caps,
        id: id.as_ref().err().copied(),
        fraud,
        revocations,
        uses,
        max_uses: b.max_uses,
        disavowals,
    };
    (facts, id.ok())
}

/// Validity of one consent record for `person` (Lean `ValidV2`). `Ok(id)` is valid. The
/// checks and their order are `legit::judge_record`'s (proved in Lean on its Aeneas extraction
/// and by Verus); this function only gathers the facts.
fn check_record<R: Registry + ?Sized, S: ConsentSources + ?Sized>(
    c: &Ctx<'_, R, S>,
    person: &str,
    rec: &SignedConsent,
    per_act_only: bool,
) -> Result<String, Refusal> {
    let (facts, id) = record_facts(c, person, rec, per_act_only);
    match judge_record(&facts) {
        Some(e) => Err(e),
        // `None` implies `facts.id` is `None`, so the id exists; the fallback never runs.
        None => id.ok_or(Refusal::BadSignature),
    }
}

/// The persons whose consent is needed, in order, deduplicated; `bool` = per-act only.
pub fn needed(n: &Needs) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    for p in &n.affected {
        if *p != n.principal && !out.iter().any(|(q, _)| q == p) {
            out.push((p.clone(), n.irreversible));
        }
    }
    if n.irreversible {
        out.push((n.principal.clone(), true));
    }
    out
}

/// What the scan of the needed persons found, besides the verdict inputs.
struct Scan {
    /// The consent sources answered fresh (`current` is `Ok(true)`).
    current: bool,
    /// Every needed person, in order, for [`gate_core`].
    persons: Persons,
    /// The first valid consent of each person who has one, in order.
    relied: Vec<Reliance>,
    /// Every readable person without a valid consent, in order.
    asks: Vec<String>,
    /// For every such person, in order: whether a disavowal voided one of their records, and
    /// why their first refused record was refused.
    failing: Vec<(bool, Option<Refusal>)>,
}

/// Reads every record of every needed person and classifies it ([`class_of`]). No rule is
/// applied here: the order of the rules is [`gate_core`]'s alone.
fn scan<R: Registry + ?Sized, S: ConsentSources + ?Sized>(c: &Ctx<'_, R, S>) -> Scan {
    let current = matches!(c.src.current(c.now), Ok(true));
    let mut people: Vec<PersonScan> = Vec::new();
    let mut relied = Vec::new();
    let mut asks = Vec::new();
    let mut failing: Vec<(bool, Option<Refusal>)> = Vec::new();
    for (person, per_act) in needed(c.needs) {
        let recs = match c.src.consents(&person, &c.req.fingerprint, &c.req.scope) {
            Ok(r) => r,
            Err(_) => {
                people.push(PersonScan::Unreadable);
                continue;
            }
        };
        let mut classes: Vec<RecClass> = Vec::new();
        let mut ok = None;
        let mut detail = None;
        for rec in &recs {
            match check_record(c, &person, rec, per_act) {
                // Keep scanning: a later signed waiver of an inalienable right still denies.
                Ok(id) => {
                    classes.push(RecClass::Valid);
                    ok.get_or_insert((id, rec.body.max_uses));
                }
                Err(e) => {
                    let class = class_of(e);
                    if class == RecClass::Other || class == RecClass::Disavowed {
                        detail.get_or_insert(e);
                    }
                    classes.push(class);
                }
            }
        }
        match ok {
            Some((consent_id, max_uses)) => relied.push(Reliance {
                person,
                consent_id,
                max_uses,
            }),
            None => {
                failing.push((classes.contains(&RecClass::Disavowed), detail));
                asks.push(person);
            }
        }
        let mut list = Records::Nil;
        for class in classes.into_iter().rev() {
            list = Records::Cons(class, Box::new(list));
        }
        people.push(PersonScan::Read(list));
    }
    let mut persons = Persons::Nil;
    for p in people.into_iter().rev() {
        persons = Persons::Cons(p, Box::new(persons));
    }
    Scan {
        current,
        persons,
        relied,
        asks,
        failing,
    }
}

/// The consent gate (see the module documentation for the order). The verdict and reason
/// are [`gate_core`]'s (proved in Lean on its Aeneas extraction and by Verus); this function
/// only reads the sources and reports who was relied on or must be asked.
pub fn decide<R: Registry + ?Sized, S: ConsentSources + ?Sized>(
    action: &Value,
    needs: Option<&Needs>,
    reg: &R,
    src: &S,
    now_ms: i64,
) -> ConsentDecision {
    let req = Canonical::from_action(action).ok();
    let inalienable_action = needs.is_some_and(|n| n.right_class == RightClass::Inalienable);
    let found = match (&req, needs) {
        (Some(req), Some(needs)) if !inalienable_action => Some(scan(&Ctx {
            req,
            needs,
            reg,
            src,
            now: now_ms,
        })),
        _ => None,
    };
    let (current, persons) = match &found {
        Some(f) => (f.current, &f.persons),
        None => (false, &Persons::Nil),
    };
    let outcome = gate_core(
        req.is_none(),
        needs.is_some(),
        inalienable_action,
        current,
        persons,
    );
    let Some(reason) = outcome_refusal(outcome) else {
        return ConsentDecision {
            verdict: Verdict::Allow,
            reason: None,
            detail: None,
            asks: Vec::new(),
            relied_on: found.map(|f| f.relied).unwrap_or_default(),
        };
    };
    match (outcome, found) {
        (GateOutcome::DeferMissing | GateOutcome::DeferDisavowed, Some(f)) => {
            // The detail explains the reason: the first person refused for it.
            let want_disavowed = outcome == GateOutcome::DeferDisavowed;
            let detail = f
                .failing
                .iter()
                .find(|(d, _)| *d == want_disavowed)
                .and_then(|(_, r)| *r);
            ConsentDecision::refuse(reason, detail, f.asks)
        }
        _ => ConsentDecision::refuse(reason, None, Vec::new()),
    }
}

#[cfg(test)]
#[path = "gate_equiv.rs"]
mod equiv;

/// Records one use of every consent the ALLOW relied on, all or nothing
/// ([`UseLog::try_use_all`]). `false` or an error means a consent was used up concurrently:
/// refuse the effect; nothing was spent.
pub fn consume<U: UseLog + ?Sized>(log: &U, d: &ConsentDecision) -> bool {
    if d.verdict != Verdict::Allow {
        return false;
    }
    let uses: Vec<(&str, u64)> = d
        .relied_on
        .iter()
        .map(|r| (r.consent_id.as_str(), r.max_uses))
        .collect();
    matches!(log.try_use_all(&uses), Ok(true))
}
