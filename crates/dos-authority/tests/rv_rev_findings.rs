//! Independent review findings for workstream A (revocation).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use dos_authority::{
    Attestors, Determination, DisqualificationNotice, RevocationLog, SignedDisqualification,
};
use dos_core::sign::SigningKey;

fn att(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[100 + n; 32])
}

fn attestors() -> Attestors {
    Attestors::new(
        vec![
            att(1).verifying_key(),
            att(2).verifying_key(),
            att(3).verifying_key(),
        ],
        2,
    )
    .unwrap()
}

fn det(d: Determination, who: &SigningKey, ev: u8, at: i64) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: d,
            subject: who.kid(),
            evidence: [ev; 32],
            at_ms: at,
        },
        &[&att(1), &att(2)],
    )
    .unwrap()
}

/// RV-1: an old reinstatement (public, validly signed k-of-n) is replayed after the key was
/// disqualified AGAIN on new evidence. No fresh k-of-n decision exists, yet the key is cleared.
#[test]
fn old_reinstatement_replay_must_not_lift_a_newer_disqualification() {
    let a = attestors();
    let k = key(2);
    let mut log = RevocationLog::new();
    log.attest(det(Determination::Disqualify, &k, 7, NOW), &a)
        .unwrap();
    let r1 = det(Determination::Reinstate, &k, 7, NOW + 1);
    log.attest(r1.clone(), &a).unwrap();
    log.attest(det(Determination::Disqualify, &k, 8, NOW + 2), &a)
        .unwrap();
    assert!(log.is_disqualified(&kid_of(&k)));
    // Attacker (anyone with the old bytes) resubmits R1.
    let _ = log.attest(r1, &a);
    assert!(
        log.is_disqualified(&kid_of(&k)),
        "stale reinstatement replay lifted a fresh disqualification"
    );
}

/// RV-2: an old disqualification replayed after a reinstatement re-disqualifies the key
/// without any new k-of-n decision (lockout of a reinstated principal by any replayer).
#[test]
fn old_disqualification_replay_must_not_undo_a_reinstatement() {
    let a = attestors();
    let k = key(2);
    let mut log = RevocationLog::new();
    let d1 = det(Determination::Disqualify, &k, 7, NOW);
    log.attest(d1.clone(), &a).unwrap();
    log.attest(det(Determination::Reinstate, &k, 7, NOW + 1), &a)
        .unwrap();
    assert!(!log.is_disqualified(&kid_of(&k)));
    let _ = log.attest(d1, &a);
    assert!(
        !log.is_disqualified(&kid_of(&k)),
        "stale disqualification replay re-disqualified a reinstated key"
    );
}
