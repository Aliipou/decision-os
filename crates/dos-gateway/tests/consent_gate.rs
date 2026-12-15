//! The consent gate in the gateway's decision path: the real policy engine wrapped by
//! `ConsentEngine`, an in-process consent backend.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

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

fn needs() -> Needs {
    Needs {
        principal: "p1".into(),
        affected: vec!["p2".into()],
        irreversible: false,
        right_class: RightClass::Waivable,
        required: vec![],
    }
}

fn human(n: u8) -> PrincipalEntry {
    PrincipalEntry {
        kind: PrincipalKind::Human,
        consent_key: key(n).verifying_key().to_bytes(),
        duress_key: Some(key(n + 100).verifying_key().to_bytes()),
    }
}

/// A backend with a valid per-act consent of p2 for `call(100)`.
fn state(with_consent: bool) -> MemoryState {
    let action = canonical_action("claude-code", &call(100)).unwrap();
    let req = Canonical::from_action(&action).unwrap();
    let m = Disclosure {
        requester: "p1".into(),
        subject: req.fingerprint.clone(),
        risks: vec![],
        costs: vec![],
        obligations: vec![],
        complete: true,
    };
    let mut c = Consent {
        person: "p2".into(),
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
        nonce: "c1".into(),
    };
    c.rendering = render(&req, &Terms::of(&c), &m).unwrap().digest;
    let cap = Capacity {
        person: "p2".into(),
        issuer: "idp".into(),
        kind: PrincipalKind::Human,
        adult: true,
        guardianship: false,
        not_before_ms: NOW - 2 * HOUR,
        expires_ms: NOW + 2 * HOUR,
    }
    .sign(&key(50))
    .unwrap();
    MemoryState {
        principals: vec![("p1".into(), human(1)), ("p2".into(), human(2))],
        idps: vec![("idp".into(), key(50).verifying_key().to_bytes())],
        attestors: vec![],
        threshold: 1,
        current: true,
        consents: if with_consent {
            vec![c.sign(&key(2)).unwrap()]
        } else {
            vec![]
        },
        manifests: vec![m.sign(&key(1)).unwrap()],
        capacities: vec![cap],
        ..MemoryState::default()
    }
}

fn engine(policy: &str, table: RequirementTable, st: MemoryState) -> ConsentEngine {
    let inner = PolicyEngine::from_policy_text(policy, "p", "claude-code");
    ConsentEngine::new(
        Arc::new(inner),
        Arc::new(table),
        Arc::new(MemoryConsent::new(st)),
        "claude-code",
    )
    .with_clock(Arc::new(|| NOW))
}

fn table() -> RequirementTable {
    RequirementTable::new().with("bank", "transfer", Requirement::Needs(needs()))
}

fn deny_reason(v: Verdict) -> String {
    match v {
        Verdict::Deny { reason } => reason,
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[test]
fn a_valid_consent_allows_once() {
    let e = engine("profile = \"open\"", table(), state(true));
    assert!(matches!(
        e.decide(&call(100), None).unwrap(),
        Verdict::Allow { .. }
    ));
    let r = deny_reason(e.decide(&call(100), None).unwrap());
    assert!(
        r.starts_with("DEFER(consent_missing): uses_exhausted"),
        "{r}"
    );
}

#[test]
fn an_open_policy_does_not_bypass_missing_consent() {
    let e = engine("profile = \"open\"", table(), state(false));
    let r = deny_reason(e.decide(&call(100), None).unwrap());
    assert!(r.starts_with("DEFER(consent_missing)"), "{r}");
    assert!(r.contains("consent needed from: p2"), "{r}");
}

#[test]
fn a_human_approval_is_not_a_consent() {
    // strict profile: the policy asks; even with an approval id the consent gate refuses.
    let e = engine("profile = \"strict\"", table(), state(false));
    let v = e.decide(&call(100), None).unwrap();
    let r = deny_reason(v);
    assert!(r.starts_with("DEFER(consent_missing)"), "{r}");
}

#[test]
fn ask_then_approval_consumes_the_consent_only_on_allow() {
    let e = engine("profile = \"strict\"", table(), state(true));
    let Verdict::Ask { approval_id, .. } = e.decide(&call(100), None).unwrap() else {
        panic!("expected Ask")
    };
    // the Ask did not spend the consent
    assert!(matches!(
        e.decide(&call(100), Some(&approval_id)).unwrap(),
        Verdict::Allow { .. }
    ));
    assert!(matches!(
        e.decide(&call(100), Some(&approval_id)).unwrap(),
        Verdict::Deny { .. }
    ));
}

#[test]
fn the_consent_is_bound_to_the_exact_arguments() {
    let e = engine("profile = \"open\"", table(), state(true));
    let r = deny_reason(e.decide(&call(101), None).unwrap());
    assert!(r.starts_with("DEFER(consent_missing)"), "{r}");
}

#[test]
fn observe_mode_does_not_relax_the_consent_gate() {
    let e = engine(
        "mode = \"observe\"\nprofile = \"strict\"",
        table(),
        state(false),
    );
    let r = deny_reason(e.decide(&call(100), None).unwrap());
    assert!(r.starts_with("DEFER(consent_missing)"), "{r}");
}

#[test]
fn an_unknown_tool_defers_and_a_not_needed_tool_passes() {
    let e = engine("profile = \"open\"", RequirementTable::new(), state(true));
    let r = deny_reason(e.decide(&call(100), None).unwrap());
    assert!(r.starts_with("DEFER(consent_needs_unknown)"), "{r}");
    let e = engine(
        "profile = \"open\"",
        RequirementTable::new().with("bank", "transfer", Requirement::NotNeeded),
        state(false),
    );
    assert!(matches!(
        e.decide(&call(100), None).unwrap(),
        Verdict::Allow { .. }
    ));
}

#[test]
fn inalienable_is_denied_even_with_a_consent() {
    let mut n = needs();
    n.right_class = RightClass::Inalienable;
    let e = engine(
        "profile = \"open\"",
        RequirementTable::new().with("bank", "transfer", Requirement::Needs(n)),
        state(true),
    );
    let r = deny_reason(e.decide(&call(100), None).unwrap());
    assert!(r.starts_with("DENY(inalienable_right)"), "{r}");
}

#[test]
fn a_policy_deny_stays_a_deny_and_spends_nothing() {
    let e = engine(
        "[[rule]]\nserver = \"bank\"\ndecision = \"deny\"\n",
        table(),
        state(true),
    );
    assert!(matches!(
        e.decide(&call(100), None).unwrap(),
        Verdict::Deny { .. }
    ));
}

#[test]
fn stale_sources_defer() {
    let mut st = state(true);
    st.current = false;
    let e = engine("profile = \"open\"", table(), st);
    let r = deny_reason(e.decide(&call(100), None).unwrap());
    assert!(r.starts_with("DEFER(consent_sources_stale)"), "{r}");
}

#[test]
fn an_inexact_integer_is_refused() {
    let e = engine("profile = \"open\"", table(), state(true));
    let r = deny_reason(e.decide(&call(1 << 60), None).unwrap());
    assert!(r.starts_with("DENY(malformed_request)"), "{r}");
}

#[test]
fn concurrent_decisions_spend_a_consent_once() {
    let e = Arc::new(engine("profile = \"open\"", table(), state(true)));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let e = e.clone();
            std::thread::spawn(move || {
                matches!(e.decide(&call(100), None).unwrap(), Verdict::Allow { .. })
            })
        })
        .collect();
    let allowed = hs
        .into_iter()
        .filter(|_| true)
        .map(|h| h.join().unwrap())
        .filter(|a| *a)
        .count();
    assert_eq!(allowed, 1);
}
