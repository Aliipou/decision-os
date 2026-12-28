//! Independent review tests for consent v2 (workstream B). Each test fails on 7e6501f.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use dos_consent::*;
use dos_core::sign::SigningKey;
use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::consent::{MemoryState, canonical_action};
use dos_gateway::{ConsentEngine, MemoryConsent, PolicyEngine, Requirement, RequirementTable};
use serde_json::json;

const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn call(amount: u64) -> CallRequest {
    CallRequest {
        server: "bank".into(),
        tool: "transfer".into(),
        arguments: json!({"to": "acct-9", "amount": amount})
            .as_object()
            .unwrap()
            .clone(),
        hints: vec![],
    }
}

fn human(n: u8) -> PrincipalEntry {
    PrincipalEntry {
        kind: PrincipalKind::Human,
        consent_key: key(n).verifying_key().to_bytes(),
        duress_key: Some(key(n + 100).verifying_key().to_bytes()),
    }
}

fn consent_for(
    person: &str,
    k: u8,
    req: &Canonical,
    m: &Disclosure,
    nonce: &str,
) -> SignedConsent {
    let mut c = Consent {
        person: person.into(),
        binding: Binding::Act {
            fingerprint: req.fingerprint.clone(),
        },
        rendering: String::new(),
        manifest: m.digest().unwrap(),
        right_class: RightClass::Waivable,
        since_ms: NOW - HOUR,
        until_ms: NOW + HOUR,
        max_uses: 1,
        termination: Termination {
            at_will: true,
            settlement: Settlement::None,
        },
        issued_ms: NOW - HOUR,
        nonce: nonce.into(),
    };
    c.rendering = render(req, &Terms::of(&c), m).unwrap().digest;
    c.sign(&key(k)).unwrap()
}

fn cap(person: &str) -> SignedCapacity {
    Capacity {
        person: person.into(),
        issuer: "idp".into(),
        kind: PrincipalKind::Human,
        adult: true,
        guardianship: false,
        not_before_ms: NOW - 2 * HOUR,
        expires_ms: NOW + 2 * HOUR,
    }
    .sign(&key(50))
    .unwrap()
}

/// p2 affected, p1 principal, irreversible: both need a per-act consent.
fn two_person_state() -> (MemoryState, Canonical, Needs) {
    let action = canonical_action("claude-code", &call(100)).unwrap();
    let req = Canonical::from_action(&action).unwrap();
    let m = Disclosure {
        requester: "p1".into(),
        subject: req.fingerprint.clone(),
        risks: vec![Risk {
            code: RiskCode::Irreversible,
            max_loss_minor: None,
            currency: None,
        }],
        costs: vec![],
        obligations: vec![],
        complete: true,
    };
    let st = MemoryState {
        principals: vec![("p1".into(), human(1)), ("p2".into(), human(2))],
        idps: vec![("idp".into(), key(50).verifying_key().to_bytes())],
        threshold: 1,
        current: true,
        consents: vec![
            consent_for("p1", 1, &req, &m, "n1"),
            consent_for("p2", 2, &req, &m, "n2"),
        ],
        manifests: vec![m.sign(&key(1)).unwrap()],
        capacities: vec![cap("p1"), cap("p2")],
        ..MemoryState::default()
    };
    let needs = Needs {
        principal: "p1".into(),
        affected: vec!["p2".into()],
        irreversible: true,
        right_class: RightClass::Waivable,
        required: vec![],
    };
    (st, req, needs)
}

/// Spec 5: "one use of every consent relied on is recorded atomically before the effect".
/// If the second consent cannot be spent, the first must not stay spent for a call that is
/// refused.
#[test]
fn rv_b1_a_refused_multi_person_consume_spends_nothing() {
    let (st, req, needs) = two_person_state();
    let mc = MemoryConsent::new(st);
    let action = canonical_action("claude-code", &call(100)).unwrap();
    let d = decide(&action, Some(&needs), &mc, &mc, NOW);
    assert_eq!(d.verdict, dos_core::verdict::Verdict::Allow, "{d:?}");
    assert_eq!(d.relied_on.len(), 2);
    // A concurrent user (another engine on the same backend) spends the principal's consent.
    let last = d.relied_on.last().unwrap().clone();
    assert!(mc.try_use(&last.consent_id, last.max_uses).unwrap());
    assert!(!consume(&mc, &d), "consume must refuse");
    let first = d.relied_on.first().unwrap();
    assert_ne!(first.person, last.person);
    assert_eq!(
        mc.uses(&first.consent_id).unwrap(),
        0,
        "the call was refused but p2's consent was burned"
    );
    let _ = req;
}

/// Revocation is future-only, but once a revocation has been received, a clock that steps
/// back must not make the revoked consent usable again.
#[test]
fn rv_b2_clock_stepping_back_does_not_resurrect_a_revoked_consent() {
    let (mut st, req, _n) = two_person_state();
    // single-person reversible setting: only p2 needed.
    let needs = Needs {
        principal: "p1".into(),
        affected: vec!["p2".into()],
        irreversible: false,
        right_class: RightClass::Waivable,
        required: vec![],
    };
    st.consents.retain(|c| c.body.person == "p2");
    // Rendering of the consent was computed without the irreversible need; the manifest still
    // discloses it, which is fine.
    let id = st.consents[0].body.id().unwrap();
    st.revocations.push(
        Revocation {
            consent_id: id,
            person: "p2".into(),
            stated_ms: NOW - 5000,
        }
        .sign(&key(2), NOW - 5000)
        .unwrap(),
    );
    let _ = req;
    let clock = Arc::new(AtomicI64::new(NOW));
    let c2 = clock.clone();
    let inner = PolicyEngine::from_policy_text("profile = \"open\"", "p", "claude-code");
    let e = ConsentEngine::new(
        Arc::new(inner),
        Arc::new(RequirementTable::new().with("bank", "transfer", Requirement::Needs(needs))),
        Arc::new(MemoryConsent::new(st)),
        "claude-code",
    )
    .with_clock(Arc::new(move || c2.load(Ordering::SeqCst)));
    let v = e.decide(&call(100), None).unwrap();
    assert!(matches!(v, Verdict::Deny { .. }), "revoked at NOW: {v:?}");
    clock.store(NOW - 10_000, Ordering::SeqCst); // the clock steps back
    let v = e.decide(&call(100), None).unwrap();
    assert!(
        matches!(v, Verdict::Deny { .. }),
        "a revoked consent was allowed again after the clock stepped back: {v:?}"
    );
}
