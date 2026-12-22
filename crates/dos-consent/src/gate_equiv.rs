//! Behaviour equivalence of the Aeneas-subset rewrite (status/refine-fdk.md).
//!
//! `decide` now takes its verdict from `legit::gate_core`, and `check_record` its checks from
//! `legit::judge_record`. `decide_reference` and `check_record_reference` below are the
//! pre-rewrite functions, copied verbatim. `check_record` must return the SAME result as the
//! reference on every record of every world below. `decide` must return the SAME
//! `ConsentDecision` (verdict, reason, detail, asks, relied-on consents) with ONE owner-approved
//! exception (E-F3-1, decided 2026-12-22): when the old fold named the FIRST failing person's
//! reason `consent_missing` and a LATER failing person's consent was disavowed, the reason is
//! now `consent_disavowed` (Lean `decideN`, order-independent), with that person's detail.
//! Every such case is counted and checked field by field. The worlds:
//! - every named world of `tests/vectors/gate.json` (the existing vectors, unchanged);
//! - generated worlds mixing several named worlds, extra persons, duplicate persons, per-person
//!   store failures and stale sources;
//! - generated record classifications fed straight to `gate_core` against the old fold.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use dos_core::canon::{Value, parse_strict};
use dos_core::store::StoreError;

use super::*;
use crate::disclosure::SignedDisclosure;
use crate::record::{RightClass, SignedConsent};

#[path = "../tests/common/mod.rs"]
mod common;

/// VERBATIM copy of `decide` before the legitimacy core was split out (refine/fdk base
/// 69e3c43), renamed; its one `check_record` call now names `check_record_reference` (the
/// verbatim old record check). Nothing else changed. The reference for the equivalence tests.
pub(super) fn decide_reference<R: Registry + ?Sized, S: ConsentSources + ?Sized>(
    action: &Value,
    needs: Option<&Needs>,
    reg: &R,
    src: &S,
    now_ms: i64,
) -> ConsentDecision {
    let Ok(req) = Canonical::from_action(action) else {
        return ConsentDecision::refuse(Refusal::MalformedRequest, None, Vec::new());
    };
    let Some(needs) = needs else {
        return ConsentDecision::refuse(Refusal::NeedsUnknown, None, Vec::new());
    };
    if needs.right_class == RightClass::Inalienable {
        return ConsentDecision::refuse(Refusal::InalienableRight, None, Vec::new());
    }
    let c = Ctx {
        req: &req,
        needs,
        reg,
        src,
        now: now_ms,
    };
    let mut relied = Vec::new();
    let mut asks = Vec::new();
    let mut first: Option<(Refusal, Option<Refusal>)> = None;
    // Every record of every needed person is scanned, then the rules apply in the Lean
    // `decideN` order (`InalSigned` before `Stale`, E-B7): the verdict does not depend on
    // which person or record is read first, and a verified waiver is DENY even when another
    // record or source is unreadable.
    let mut stale = !matches!(src.current(now_ms), Ok(true));
    let mut inalienable = false;
    for (person, per_act) in needed(needs) {
        let recs = match src.consents(&person, &req.fingerprint, &req.scope) {
            Ok(r) => r,
            Err(_) => {
                stale = true;
                continue;
            }
        };
        let mut ok = None;
        let mut detail = None;
        let mut disavowed = false;
        for rec in &recs {
            match check_record_reference(&c, &person, rec, per_act) {
                // Keep scanning: a later signed waiver of an inalienable right still denies.
                Ok(id) => {
                    ok.get_or_insert((id, rec.body.max_uses));
                }
                Err(Refusal::InalienableRight) => inalienable = true,
                Err(Refusal::SourcesStale) => stale = true,
                Err(e) => {
                    disavowed |= e == Refusal::ConsentDisavowed;
                    detail.get_or_insert(e);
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
                let r = if disavowed {
                    Refusal::ConsentDisavowed
                } else {
                    Refusal::ConsentMissing
                };
                first.get_or_insert((r, detail));
                asks.push(person);
            }
        }
    }
    if inalienable {
        return ConsentDecision::refuse(Refusal::InalienableRight, None, Vec::new());
    }
    if stale {
        return ConsentDecision::refuse(Refusal::SourcesStale, None, Vec::new());
    }
    if let Some((r, d)) = first {
        return ConsentDecision::refuse(r, d, asks);
    }
    ConsentDecision {
        verdict: Verdict::Allow,
        reason: None,
        detail: None,
        asks: Vec::new(),
        relied_on: relied,
    }
}

/// The store-error mapping the reference uses (moved here from `gate.rs`, which no longer needs it).
fn st<T>(r: Result<T, StoreError>) -> Result<T, Refusal> {
    r.map_err(|_| Refusal::SourcesStale)
}

/// VERBATIM copy of `check_record` before the record judge was split out (refine/fdk round 2),
/// renamed. The reference for the record-level equivalence tests.
pub(super) fn check_record_reference<R: Registry + ?Sized, S: ConsentSources + ?Sized>(
    c: &Ctx<'_, R, S>,
    person: &str,
    rec: &SignedConsent,
    per_act_only: bool,
) -> Result<String, Refusal> {
    let b = &rec.body;
    let t = c.now;
    if b.person != person {
        return Err(Refusal::BindingMismatch);
    }
    let entry = st(c.reg.principal(person, t))?.ok_or(Refusal::UnknownPerson)?;
    if entry.kind != PrincipalKind::Human {
        return Err(Refusal::PrincipalNotHuman);
    }
    if !rec.verify(&entry.consent_key) {
        return Err(Refusal::BadSignature);
    }
    let bound = match &b.binding {
        Binding::Act { fingerprint } => *fingerprint == c.req.fingerprint,
        Binding::Standing { scope } => *scope == c.req.scope,
    };
    if !bound {
        return Err(Refusal::BindingMismatch);
    }
    // A signed record bound to this request that touches an inalienable right (Lean
    // `InalSigned`): tagged so, not terminable at will, or its manifest waives such a right.
    let manifest = st(c.src.manifest(&b.manifest))?;
    let matching = manifest.as_ref().filter(|m| {
        m.body.digest().ok().as_deref() == Some(b.manifest.as_str())
            && m.body.subject == b.binding.subject()
    });
    if b.touches_inalienable() || matching.is_some_and(|m| m.body.waives_inalienable()) {
        return Err(Refusal::InalienableRight);
    }
    if person == c.req.actor {
        return Err(Refusal::PersonIsActor);
    }
    if per_act_only && matches!(b.binding, Binding::Standing { .. }) {
        return Err(Refusal::StandingNotAllowed);
    }
    if !b.term_ok() || b.issued_ms > t {
        return Err(Refusal::TermInvalid);
    }
    if t < b.since_ms {
        return Err(Refusal::NotYetValid);
    }
    if t >= b.until_ms {
        return Err(Refusal::Expired);
    }
    // Disclosure manifest.
    if manifest.is_none() {
        return Err(Refusal::ManifestMissing);
    }
    let Some(m) = matching else {
        return Err(Refusal::ManifestMismatch);
    };
    let requester = st(c.reg.principal(&m.body.requester, t))?.ok_or(Refusal::ManifestUnsigned)?;
    if requester.kind != PrincipalKind::Human {
        return Err(Refusal::ManifestUnsigned);
    }
    m.verify(&requester.consent_key)?;
    if !m.body.complete {
        return Err(Refusal::DisclosureIncomplete);
    }
    let irrev = c
        .needs
        .irreversible
        .then_some(Required::Risk(RiskCode::Irreversible));
    if !c
        .needs
        .required
        .iter()
        .copied()
        .chain(irrev)
        .all(|r| m.body.discloses(r))
    {
        return Err(Refusal::DisclosureOmitted);
    }
    // What you see is what you sign.
    let shown = render(c.req, &Terms::of(b), &m.body)?;
    if shown.digest != b.rendering {
        return Err(Refusal::RenderingMismatch);
    }
    // Capacity at consent time and at decision time.
    let caps = st(c.src.capacities(person))?;
    let mut at_issue = false;
    let mut at_now = false;
    for cap in &caps {
        let Some(key) = st(c.reg.identity_provider(&cap.body.issuer, t))? else {
            continue;
        };
        if !cap.verify(&key) {
            continue;
        }
        at_issue |= cap.body.holds_at(person, b.issued_ms);
        at_now |= cap.body.holds_at(person, t);
    }
    if !(at_issue && at_now) {
        return Err(Refusal::NoCapacity);
    }
    let id = b.id()?;
    // Fraud voids from the start.
    let (attestors, k) = st(c.reg.fraud_attestors())?;
    for f in st(c.src.fraud_findings(&id))? {
        if f.consent_id == id && f.established(&attestors, k) {
            return Err(Refusal::FraudVoided);
        }
    }
    // Revocation: future-only. An unverifiable revocation is a corrupt source, not "none".
    let keys = keys_of(&entry);
    for r in st(c.src.revocations(&id))? {
        if r.body.consent_id != id || r.body.person != person || !keys.iter().any(|k| r.verify(k)) {
            return Err(Refusal::SourcesStale);
        }
        if r.effective_ms() <= t {
            return Err(Refusal::Revoked);
        }
    }
    if st(c.src.uses(&id))? >= b.max_uses {
        return Err(Refusal::UsesExhausted);
    }
    for d in st(c.src.disavowals(person))? {
        if d.body.person != person || !keys.iter().any(|k| d.verify(k)) {
            return Err(Refusal::SourcesStale);
        }
        if d.covers(person, &id, b.issued_ms, t) {
            return Err(Refusal::ConsentDisavowed);
        }
    }
    Ok(id)
}

/// A world whose consent store fails for one person, and whose freshness may be overridden.
struct Mixed {
    w: common::World,
    fail_for: Option<String>,
}

impl Registry for Mixed {
    fn principal(&self, kid: &str, now: i64) -> Result<Option<PrincipalEntry>, StoreError> {
        self.w.principal(kid, now)
    }
    fn identity_provider(&self, kid: &str, now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        self.w.identity_provider(kid, now)
    }
    fn fraud_attestors(&self) -> Result<Attestors, StoreError> {
        self.w.fraud_attestors()
    }
}

impl ConsentSources for Mixed {
    fn current(&self, now: i64) -> Result<bool, StoreError> {
        self.w.current(now)
    }
    fn consents(&self, p: &str, fp: &str, scope: &str) -> Result<Vec<SignedConsent>, StoreError> {
        if self.fail_for.as_deref() == Some(p) {
            return Err(StoreError::Unavailable);
        }
        self.w.consents(p, fp, scope)
    }
    fn manifest(&self, d: &str) -> Result<Option<SignedDisclosure>, StoreError> {
        ConsentSources::manifest(&self.w, d)
    }
    fn capacities(&self, p: &str) -> Result<Vec<crate::record::SignedCapacity>, StoreError> {
        self.w.capacities(p)
    }
    fn revocations(&self, id: &str) -> Result<Vec<crate::record::ReceivedRevocation>, StoreError> {
        self.w.revocations(id)
    }
    fn disavowals(&self, p: &str) -> Result<Vec<crate::record::ReceivedDisavowal>, StoreError> {
        self.w.disavowals(p)
    }
    fn fraud_findings(&self, id: &str) -> Result<Vec<crate::record::FraudFinding>, StoreError> {
        self.w.fraud_findings(id)
    }
    fn uses(&self, id: &str) -> Result<u64, StoreError> {
        self.w.uses(id)
    }
}

fn both(m: &Mixed) -> (ConsentDecision, ConsentDecision) {
    let w = &m.w;
    (
        decide(&w.action, w.needs.as_ref(), m, m, w.now),
        decide_reference(&w.action, w.needs.as_ref(), m, m, w.now),
    )
}

/// `new` equals `old`, or differs only by the E-F3-1 reason rule. Returns whether it differed.
fn same_or_disavowal_wins(m: &Mixed, new: &ConsentDecision, old: &ConsentDecision) -> bool {
    if new == old {
        return false;
    }
    assert_eq!(
        old.reason,
        Some(Refusal::ConsentMissing),
        "{new:?} vs {old:?}"
    );
    assert_eq!(
        new.reason,
        Some(Refusal::ConsentDisavowed),
        "{new:?} vs {old:?}"
    );
    assert_eq!(
        (new.verdict, &new.asks, &new.relied_on),
        (old.verdict, &old.asks, &old.relied_on)
    );
    // Some asked person, not the first, has a record refused as disavowed, and the detail is
    // the reference's refusal of that person's first refused record.
    let w = &m.w;
    let req = Canonical::from_action(&w.action).unwrap();
    let needs = w.needs.as_ref().unwrap();
    let c = Ctx {
        req: &req,
        needs,
        reg: m,
        src: m,
        now: w.now,
    };
    let mut found = None;
    for (person, per_act) in needed(needs) {
        if !new.asks.contains(&person) {
            continue;
        }
        let recs = ConsentSources::consents(m, &person, &req.fingerprint, &req.scope).unwrap();
        let res: Vec<_> = recs
            .iter()
            .map(|r| check_record_reference(&c, &person, r, per_act))
            .collect();
        if res.contains(&Err(Refusal::ConsentDisavowed)) {
            found = res.iter().find_map(|r| r.as_ref().err().copied());
            break;
        }
    }
    assert!(found.is_some(), "no disavowed asked person: {new:?}");
    assert_eq!(new.detail, found);
    true
}

/// `check_record` returns what the verbatim reference returns, on every record of every needed
/// person of the world (and of every person in `extra`). Returns the number compared.
fn records_agree(m: &Mixed, extra: &[&str]) -> usize {
    let w = &m.w;
    let Ok(req) = Canonical::from_action(&w.action) else {
        return 0;
    };
    let Some(needs) = w.needs.as_ref() else {
        return 0;
    };
    let c = Ctx {
        req: &req,
        needs,
        reg: m,
        src: m,
        now: w.now,
    };
    let mut people: Vec<(String, bool)> = needed(needs);
    for p in extra {
        people.push((p.to_string(), false));
        people.push((p.to_string(), true));
    }
    let mut n = 0;
    for (person, per_act) in people {
        let Ok(recs) = ConsentSources::consents(m, &person, &req.fingerprint, &req.scope) else {
            continue;
        };
        for rec in &recs {
            assert_eq!(
                check_record(&c, &person, rec, per_act),
                check_record_reference(&c, &person, rec, per_act),
                "person {person} per_act {per_act} record {:?}",
                rec.body
            );
            n += 1;
        }
    }
    n
}

fn vector_names() -> Vec<String> {
    let doc = parse_strict(include_bytes!("../tests/vectors/gate.json")).unwrap();
    let Value::Object(o) = doc else { panic!() };
    let Some((_, Value::Array(vs))) = o.into_iter().find(|(k, _)| k == "vectors") else {
        panic!()
    };
    vs.into_iter()
        .map(|v| {
            let Value::Object(o) = v else { panic!() };
            match o.into_iter().find(|(k, _)| k == "name") {
                Some((_, Value::String(s))) => s,
                _ => panic!(),
            }
        })
        .collect()
}

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

#[test]
fn equivalent_on_every_gate_vector() {
    let names = vector_names();
    assert!(names.len() >= 50, "{}", names.len());
    for name in &names {
        let m = Mixed {
            w: common::mutate(name),
            fail_for: None,
        };
        let (new, old) = both(&m);
        assert_eq!(new, old, "vector {name}");
        records_agree(&m, &["p1", "p2", "agent-1"]);
    }
}

#[test]
fn equivalent_on_generated_worlds() {
    let mut differed = 0usize;
    let mut records = 0usize;
    let names = vector_names();
    let people = ["p1", "p2", "p3", "agent-1"];
    let mut rng = Rng(0x00f3_fd00_u64.wrapping_add(0x9e37_79b9_7f4a_7c15));
    let cases = 600;
    let mut verdicts = [0usize; 5];
    let mut reasons: Vec<String> = Vec::new();
    for case in 0..cases {
        let a = &names[rng.below(names.len())];
        let b = &names[rng.below(names.len())];
        let c = &names[rng.below(names.len())];
        let mut w = common::mutate(a);
        let wb = common::mutate(b);
        let wc = common::mutate(c);
        let mut extra: Vec<SignedConsent> = wb.consents.into_iter().chain(wc.consents).collect();
        while !extra.is_empty() {
            let i = rng.below(extra.len());
            let x = extra.swap_remove(i);
            if rng.coin() {
                let at = rng.below(w.consents.len() + 1);
                w.consents.insert(at, x);
            }
        }
        w.manifests.extend(wb.manifests);
        w.manifests.extend(wc.manifests);
        if rng.coin() {
            w.revocations.extend(wb.revocations);
            w.disavowals.extend(wb.disavowals);
            w.findings.extend(wb.findings);
        }
        if rng.coin() {
            w.revocations.extend(wc.revocations);
            w.disavowals.extend(wc.disavowals);
            w.findings.extend(wc.findings);
        }
        match rng.below(6) {
            0 => w.current = Ok(false),
            1 => w.current = Err(StoreError::Unavailable),
            _ => {}
        }
        w.all_records = rng.below(4) == 0;
        if let Some(n) = w.needs.as_mut() {
            for _ in 0..rng.below(4) {
                let p = people[rng.below(people.len())].to_string();
                let at = rng.below(n.affected.len() + 1);
                n.affected.insert(at, p);
            }
            if rng.below(3) == 0 {
                n.irreversible = !n.irreversible;
            }
            if rng.below(12) == 0 {
                n.right_class = RightClass::Inalienable;
            }
        }
        let fail_for = if rng.below(5) == 0 {
            Some(people[rng.below(people.len())].to_string())
        } else {
            None
        };
        let m = Mixed { w, fail_for };
        let (new, old) = both(&m);
        if same_or_disavowal_wins(&m, &new, &old) {
            differed += 1;
        }
        let _ = case;
        records += records_agree(&m, &people);
        verdicts[Verdict::ALL.iter().position(|v| *v == new.verdict).unwrap()] += 1;
        let r = new.reason_text();
        if !reasons.contains(&r) {
            reasons.push(r);
        }
    }
    // The generator reaches every verdict of the gate and many distinct reasons.
    assert!(
        verdicts[0] > 0 && verdicts[3] > 0 && verdicts[4] > 0,
        "{verdicts:?}"
    );
    assert!(reasons.len() >= 12, "{reasons:?}");
    // Measured 2026-12-22: 2983 records, 2 reason changes; the floor guards the generator.
    assert!(records >= 2_500, "{records}");
    // The E-F3-1 change is rare in mixed worlds; its dedicated test is below.
    assert!(differed <= cases / 10, "{differed}");
}

/// E-F3-1: the reason does not depend on the order of the needed persons. One person has no
/// consent at all, the other's consent was disavowed: `consent_disavowed` either way round
/// (the old fold said `consent_missing` when the person without a consent came first).
#[test]
fn a_disavowal_wins_whatever_the_person_order() {
    let base = common::mutate("disavowed_one");
    let Some(n) = base.needs.as_ref() else {
        panic!()
    };
    let disavowed = n.affected[0].clone();
    for first_is_missing in [true, false] {
        let mut w = common::mutate("disavowed_one");
        let n = w.needs.as_mut().unwrap();
        n.affected = if first_is_missing {
            vec!["p-nobody".to_string(), disavowed.clone()]
        } else {
            vec![disavowed.clone(), "p-nobody".to_string()]
        };
        let m = Mixed { w, fail_for: None };
        let (new, old) = both(&m);
        assert_eq!(new.verdict, Verdict::Defer);
        assert_eq!(
            new.reason,
            Some(Refusal::ConsentDisavowed),
            "{first_is_missing}"
        );
        assert_eq!(new.detail, Some(Refusal::ConsentDisavowed));
        assert_eq!(new.asks.len(), 2);
        let old_reason = if first_is_missing {
            Refusal::ConsentMissing
        } else {
            Refusal::ConsentDisavowed
        };
        assert_eq!(old.reason, Some(old_reason));
        assert_eq!(same_or_disavowal_wins(&m, &new, &old), first_is_missing);
    }
}

/// The old fold of `decide` (inalienable, then stale, then the first failing person), on
/// classes instead of records: `None` = the person's records could not be listed.
fn old_fold(current: bool, people: &[Option<Vec<RecClass>>]) -> GateOutcome {
    let mut stale = !current;
    let mut inalienable = false;
    let mut first: Option<GateOutcome> = None;
    for p in people {
        let Some(recs) = p else {
            stale = true;
            continue;
        };
        let mut ok = false;
        let mut disavowed = false;
        for r in recs {
            match r {
                RecClass::Valid => ok = true,
                RecClass::Inalienable => inalienable = true,
                RecClass::Stale => stale = true,
                RecClass::Disavowed => disavowed = true,
                RecClass::Other => {}
            }
        }
        if !ok {
            first.get_or_insert(if disavowed {
                GateOutcome::DeferDisavowed
            } else {
                GateOutcome::DeferMissing
            });
        }
    }
    if inalienable {
        return GateOutcome::DenyInalienable;
    }
    if stale {
        return GateOutcome::DeferStale;
    }
    first.unwrap_or(GateOutcome::Allow)
}

/// Lean `decideN` on classes, as it reads: inalienable, stale, all valid, any failing person
/// with a disavowed record, missing.
fn spec_fold(current: bool, people: &[Option<Vec<RecClass>>]) -> GateOutcome {
    let read = || people.iter().flatten();
    let failing = || read().filter(|r| !r.contains(&RecClass::Valid));
    if read().any(|r| r.contains(&RecClass::Inalienable)) {
        GateOutcome::DenyInalienable
    } else if !current
        || people.iter().any(Option::is_none)
        || read().any(|r| r.contains(&RecClass::Stale))
    {
        GateOutcome::DeferStale
    } else if failing().next().is_none() {
        GateOutcome::Allow
    } else if failing().any(|r| r.contains(&RecClass::Disavowed)) {
        GateOutcome::DeferDisavowed
    } else {
        GateOutcome::DeferMissing
    }
}

fn to_persons(people: &[Option<Vec<RecClass>>]) -> Persons {
    let mut ps = Persons::Nil;
    for p in people.iter().rev() {
        let scan = match p {
            None => PersonScan::Unreadable,
            Some(recs) => {
                let mut l = Records::Nil;
                for r in recs.iter().rev() {
                    l = Records::Cons(*r, Box::new(l));
                }
                PersonScan::Read(l)
            }
        };
        ps = Persons::Cons(scan, Box::new(ps));
    }
    ps
}

#[test]
fn gate_core_equals_the_old_fold_on_generated_classes() {
    let all = [
        RecClass::Valid,
        RecClass::Inalienable,
        RecClass::Stale,
        RecClass::Disavowed,
        RecClass::Other,
    ];
    let mut rng = Rng(0x5eed_1e9a_u64);
    let mut seen = Vec::new();
    let mut changed = 0usize;
    for _ in 0..20_000 {
        let people: Vec<Option<Vec<RecClass>>> = (0..rng.below(5))
            .map(|_| {
                if rng.below(8) == 0 {
                    None
                } else {
                    Some((0..rng.below(5)).map(|_| all[rng.below(5)]).collect())
                }
            })
            .collect();
        let current = rng.below(6) != 0;
        let want = spec_fold(current, &people);
        let got = gate_core(false, true, false, current, &to_persons(&people));
        assert_eq!(got, want, "current={current} people={people:?}");
        // The old fold agrees except for the one intended change (E-F3-1).
        let old = old_fold(current, &people);
        if got != old {
            assert_eq!(
                (old, got),
                (GateOutcome::DeferMissing, GateOutcome::DeferDisavowed)
            );
            changed += 1;
        }
        // Any order of the persons gives the same outcome.
        let mut rev = people.clone();
        rev.reverse();
        assert_eq!(
            gate_core(false, true, false, current, &to_persons(&rev)),
            got
        );
        if !seen.contains(&got) {
            seen.push(got);
        }
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(changed > 0);
    // The early exits, before any person is read.
    assert_eq!(
        gate_core(true, false, true, false, &Persons::Nil),
        GateOutcome::DenyMalformed
    );
    assert_eq!(
        gate_core(false, false, true, true, &Persons::Nil),
        GateOutcome::DeferNeedsUnknown
    );
    assert_eq!(
        gate_core(false, true, true, true, &Persons::Nil),
        GateOutcome::DenyInalienable
    );
}

/// A long record list (recursion depth) is handled without exhausting the test thread's stack.
#[test]
fn gate_core_handles_ten_thousand_records() {
    let mut recs = vec![RecClass::Other; 10_000];
    recs.push(RecClass::Valid);
    let people = vec![Some(recs)];
    assert_eq!(
        gate_core(false, true, false, true, &to_persons(&people)),
        GateOutcome::Allow
    );
}

/// The judge's term rule equals `Consent::term_ok` (the old check), at the i64 extremes too.
#[test]
fn judge_term_rule_equals_the_old_term_ok() {
    let w = common::mutate("none");
    let base = w.consents[0].body.clone();
    let edge = [
        i64::MIN,
        i64::MIN + 1,
        -crate::record::MAX_STANDING_TERM_MS,
        -1,
        0,
        1,
        crate::record::MAX_ACT_TERM_MS,
        crate::record::MAX_ACT_TERM_MS + 1,
        crate::record::MAX_STANDING_TERM_MS,
        crate::record::MAX_STANDING_TERM_MS + 1,
        i64::MAX - crate::record::MAX_STANDING_TERM_MS,
        i64::MAX - 1,
        i64::MAX,
    ];
    let uses = [0u64, 1, 2, 999, 1000, 1001, u64::MAX];
    let mut rng = Rng(0x7e4a_0b5e_u64);
    let mut agree = [0usize; 2];
    for case in 0..40_000 {
        let pick = |rng: &mut Rng| {
            if rng.coin() {
                edge[rng.below(edge.len())]
            } else {
                edge[rng.below(edge.len())].wrapping_add((rng.below(5) as i64) - 2)
            }
        };
        let mut b = base.clone();
        b.since_ms = pick(&mut rng);
        b.until_ms = if rng.coin() {
            pick(&mut rng)
        } else {
            b.since_ms
                .wrapping_add(rng.next() as i64 % (crate::record::MAX_STANDING_TERM_MS + 2))
        };
        b.issued_ms = if rng.coin() {
            pick(&mut rng)
        } else {
            b.since_ms
        };
        b.max_uses = uses[rng.below(uses.len())];
        b.binding = if rng.coin() {
            crate::record::Binding::Act {
                fingerprint: "fp".to_string(),
            }
        } else {
            crate::record::Binding::Standing {
                scope: "sc".to_string(),
            }
        };
        let got = crate::legit::term_rule(
            matches!(b.binding, crate::record::Binding::Standing { .. }),
            b.issued_ms,
            b.since_ms,
            b.until_ms,
            b.max_uses,
        );
        assert_eq!(got, b.term_ok(), "case {case}: {b:?}");
        agree[usize::from(got)] += 1;
    }
    assert!(agree[0] > 1000 && agree[1] > 1000, "{agree:?}");
}
