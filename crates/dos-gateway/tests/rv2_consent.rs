//! Round-2 review probes for consent v2 (workstream B). Each fails on 74dccdd.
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
use dos_gateway::consent::{FileUseLog, HighWaterClock, MemoryState, canonical_action};
use dos_gateway::{ConsentEngine, MemoryConsent, PolicyEngine, Requirement, RequirementTable};
use serde_json::json;

const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn call() -> CallRequest {
    CallRequest {
        server: "bank".into(),
        tool: "transfer".into(),
        arguments: json!({"to": "acct-9", "amount": 100u64})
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

/// p2 affected, p1 principal, reversible: only p2 needs a consent.
fn state() -> (MemoryState, Needs) {
    let action = canonical_action("claude-code", &call()).unwrap();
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
        nonce: "n2".into(),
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
    let st = MemoryState {
        principals: vec![("p1".into(), human(1)), ("p2".into(), human(2))],
        idps: vec![("idp".into(), key(50).verifying_key().to_bytes())],
        threshold: 1,
        current: true,
        consents: vec![c.sign(&key(2)).unwrap()],
        manifests: vec![m.sign(&key(1)).unwrap()],
        capacities: vec![cap],
        ..MemoryState::default()
    };
    let needs = Needs {
        principal: "p1".into(),
        affected: vec!["p2".into()],
        irreversible: false,
        right_class: RightClass::Waivable,
        required: vec![],
    };
    (st, needs)
}

fn engine(
    needs: Needs,
    mc: Arc<MemoryConsent>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
) -> ConsentEngine {
    let inner = PolicyEngine::from_policy_text("profile = \"open\"", "p", "claude-code");
    ConsentEngine::new(
        Arc::new(inner),
        Arc::new(RequirementTable::new().with("bank", "transfer", Requirement::Needs(needs))),
        mc,
        "claude-code",
    )
    .with_clock(clock)
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rv2_consent_{}_{name}", std::process::id()));
    let _ = std::fs::remove_file(&d);
    d
}

/// Two gateway processes (two opens) on one use-log file each keep their own in-memory
/// counts and never re-read the file, so both can spend the single use of one consent.
#[test]
fn rv2_two_openers_of_one_file_cannot_both_spend_the_last_use() {
    let p = tmp("two_openers");
    let a = FileUseLog::open(&p).unwrap();
    let b = FileUseLog::open(&p).unwrap();
    let id = "ab12";
    let first = a.try_use(id, 1).unwrap();
    let second = b.try_use(id, 1).unwrap();
    let _ = std::fs::remove_file(&p);
    assert!(
        !(first && second),
        "max_uses = 1 but two openers of the same file both got a use"
    );
}

/// The high-water mark is in memory only. A revocation stamped at the high-water mark
/// (received at NOW) is "in the future" for a restarted engine whose clock reads earlier,
/// so the revoked consent is allowed again.
#[test]
fn rv2_restart_with_earlier_clock_does_not_revive_a_revoked_consent() {
    let (st, needs) = state();
    let id = st.consents[0].body.id().unwrap();
    let mc = Arc::new(MemoryConsent::new(st));
    let hw = Arc::new(HighWaterClock::new(Arc::new(|| NOW)));
    let mc_clock = MemoryConsent::new(MemoryState::default()).with_clock(hw.clone());
    let _ = mc_clock; // (the same stamping is done below on the shared backend)
    // The shared backend stamps with the live high-water mark.
    let shared = Arc::try_unwrap(mc).ok().unwrap().with_clock(hw.clone());
    let shared = Arc::new(shared);
    shared.receive_revocation(
        Revocation {
            consent_id: id,
            person: "p2".into(),
            stated_ms: NOW - 5000,
        }
        .sign(&key(2), NOW - 5000)
        .unwrap(),
    );
    let e1 = engine(needs.clone(), shared.clone(), Arc::new(|| NOW));
    assert!(matches!(
        e1.decide(&call(), None).unwrap(),
        Verdict::Deny { .. }
    ));
    // Restart: new high-water clock, wall clock stepped back 10 s. Same persisted backend.
    let e2 = engine(needs, shared, Arc::new(|| NOW - 10_000));
    let v = e2.decide(&call(), None).unwrap();
    assert!(
        matches!(v, Verdict::Deny { .. }),
        "revoked consent allowed after restart with an earlier clock: {v:?}"
    );
}

/// One out-of-range reading (i64::MAX) pins the high-water mark for the life of the engine:
/// every later decision sees time = i64::MAX and every consent is expired.
#[test]
fn rv2_one_absurd_clock_reading_does_not_pin_the_engine_forever() {
    let (st, needs) = state();
    let mc = Arc::new(MemoryConsent::new(st));
    let reading = Arc::new(std::sync::atomic::AtomicI64::new(i64::MAX));
    let r2 = reading.clone();
    let e = engine(
        needs,
        mc,
        Arc::new(move || r2.load(std::sync::atomic::Ordering::SeqCst)),
    );
    let _ = e.decide(&call(), None).unwrap();
    reading.store(NOW, std::sync::atomic::Ordering::SeqCst);
    let v = e.decide(&call(), None).unwrap();
    assert!(
        matches!(v, Verdict::Allow { .. }),
        "engine pinned at i64::MAX by one reading: {v:?}"
    );
}
