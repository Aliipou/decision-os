//! Behaviour equivalence of the Aeneas-subset rewrite (status/refine-fdk.md).
//!
//! `decide` now takes its verdict from `legit::gate_core`. `decide_reference` below is the
//! pre-rewrite `decide`, copied verbatim. Every test here requires the two to return the SAME
//! `ConsentDecision` (verdict, reason, detail, asks, relied-on consents), on:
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
/// 69e3c43), renamed. Only the name changed. The reference for the equivalence tests.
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
            match check_record(&c, &person, rec, per_act) {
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
    }
}

#[test]
fn equivalent_on_generated_worlds() {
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
        assert_eq!(new, old, "case {case}: worlds {a} + {b} + {c}");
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
        let want = old_fold(current, &people);
        let got = gate_core(false, true, false, current, &to_persons(&people));
        assert_eq!(got, want, "current={current} people={people:?}");
        if !seen.contains(&got) {
            seen.push(got);
        }
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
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
