//! Review round 2 (workstream A, revocation): probes of the per-subject determination
//! sequence (`at_ms`) added to close RV-1 / RV-2.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::{
    Attestors, Determination, DisqualificationNotice, RevocationLog, SignedDisqualification,
};
use dos_core::sign::SigningKey;

const NOW: i64 = 1_700_000_000_000;
const MAX_SAFE: i64 = 9_007_199_254_740_991;

fn att(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[100 + n; 32])
}

fn attestors() -> Attestors {
    Attestors::new(vec![att(1).verifying_key(), att(2).verifying_key()], 2).unwrap()
}

fn det(d: Determination, who: &SigningKey, at: i64) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: d,
            subject: who.kid(),
            evidence: [9; 32],
            at_ms: at,
        },
        &[&att(1), &att(2)],
    )
    .unwrap()
}

/// RV2-1: the sequence is the signed `at_ms` and has no upper bound. One genuine k-of-n
/// reinstatement whose `at_ms` is far ahead of real time (a unit slip: microseconds for
/// milliseconds; here the largest encodable value) makes the subject un-disqualifiable for
/// ever: every later genuine k-of-n disqualification is refused as stale, and the log is
/// append-only, so nothing can reset it. The state a caller can poison is the per-subject
/// high-water mark.
#[test]
fn a_far_future_reinstatement_must_not_make_a_key_undisqualifiable_for_ever() {
    let a = attestors();
    let k = SigningKey::from_bytes(&[42; 32]);
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    log.attest(det(Determination::Disqualify, &k, NOW), &a)
        .unwrap();
    // Genuine k-of-n reinstatement, with a mistaken, far-future time.
    let far = log.attest(det(Determination::Reinstate, &k, MAX_SAFE), &a);
    assert!(!log.is_disqualified(&k.kid().to_hex()) || far.is_err());
    // The key misbehaves again, and k-of-n disqualify it again at a realistic time.
    let again = log.attest(det(Determination::Disqualify, &k, NOW + 60_000), &a);
    assert!(
        far.is_err() || again.is_ok(),
        "after a far-future reinstatement every genuine later disqualification is refused \
         ({again:?}): the key is permanently immune"
    );
    assert!(far.is_err() || log.is_disqualified(&k.kid().to_hex()));
}

/// RV2-2: Rust and the Lean model of the same gate disagree on the first determination.
/// `Revocation.step` in `formal/core-v2/Revocation.lean` accepts `d` only if
/// `lastSeq d.k log < d.q` with `lastSeq [] = 0`, so a first determination with sequence 0 is
/// never accepted; `RevocationLog::attest` accepts it (no earlier determination).
#[test]
fn the_gate_accepts_exactly_what_the_lean_gate_accepts_at_sequence_zero() {
    let a = attestors();
    let k = SigningKey::from_bytes(&[43; 32]);
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    let r = log.attest(det(Determination::Disqualify, &k, 0), &a);
    assert!(
        r.is_err(),
        "Rust accepted a first determination with at_ms = 0 that the Lean `step` refuses"
    );
}

/// Control (passes): reorder, duplicate, equal `at_ms`, and an older record never change the
/// state of the newest determination.
#[test]
fn control_reorder_duplicate_and_equal_sequence() {
    let a = attestors();
    let k = SigningKey::from_bytes(&[44; 32]);
    let kid = k.kid().to_hex();
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    let d1 = det(Determination::Disqualify, &k, NOW + 1);
    let r2 = det(Determination::Reinstate, &k, NOW + 2);
    log.attest(r2.clone(), &a).unwrap();
    assert!(log.attest(d1, &a).is_err());
    assert!(!log.is_disqualified(&kid));
    assert!(log.attest(r2, &a).is_err());
    // Equal at_ms with a different body (evidence and type).
    let same = det(Determination::Disqualify, &k, NOW + 2);
    assert!(log.attest(same, &a).is_err());
    assert!(!log.is_disqualified(&kid));
}
