//! Review round 2 fixes (workstream A, revocation), log side: the bound on a
//! determination's `at_ms` (RV2-1) and the first sequence number (RV2-2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::{
    Accepted, Attestors, AuthorityError, Determination, DisqualificationNotice, RevocationLog,
    SignedDisqualification,
};
use dos_core::sign::SigningKey;

const NOW: i64 = 1_700_000_000_000;
const SKEW: i64 = 300_000;

fn att(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[150 + n; 32])
}

fn attestors() -> Attestors {
    Attestors::new(vec![att(1).verifying_key(), att(2).verifying_key()], 2).unwrap()
}

fn det(d: Determination, who: u8, at: i64) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: d,
            subject: SigningKey::from_bytes(&[who; 32]).kid(),
            evidence: [1; 32],
            at_ms: at,
        },
        &[&att(1), &att(2)],
    )
    .unwrap()
}

/// With no clock given, the log's own trusted time (the acceptance time of its newest
/// entry) bounds the next determination, for every subject, exactly at `SKEW`.
#[test]
fn without_a_clock_the_log_time_bounds_the_next_determination_exactly() {
    let a = attestors();
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    log.attest(det(Determination::Disqualify, 1, NOW), &a)
        .unwrap();
    assert_eq!(
        log.attest(det(Determination::Disqualify, 2, NOW + SKEW + 1), &a),
        Err(AuthorityError::DeterminationInFuture)
    );
    assert_eq!(log.epoch(), 1);
    assert_eq!(
        log.attest(det(Determination::Disqualify, 2, NOW + SKEW), &a),
        Ok(Accepted::Appended(2))
    );
    // Acceptance does not move the log time to `at_ms`: no creep of SKEW per record.
    assert_eq!(
        log.attest(det(Determination::Disqualify, 3, NOW + SKEW + 1), &a),
        Err(AuthorityError::DeterminationInFuture)
    );
}

/// With a clock, the clock is the bound, and a refusal leaves the sequence as it was.
#[test]
fn with_a_clock_the_clock_is_the_bound_and_a_refusal_keeps_the_sequence() {
    let a = attestors();
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    assert_eq!(
        log.attest_at(
            det(Determination::Disqualify, 1, NOW + SKEW + 1),
            &a,
            Some(NOW)
        ),
        Err(AuthorityError::DeterminationInFuture)
    );
    log.attest_at(det(Determination::Disqualify, 1, NOW + SKEW), &a, Some(NOW))
        .unwrap();
    assert_eq!(log.entries().first().unwrap().accepted_at_ms(), NOW);
    assert_eq!(
        log.attest_at(
            det(Determination::Reinstate, 1, i64::from(i32::MAX) * 4_000_000),
            &a,
            Some(NOW)
        ),
        Err(AuthorityError::DeterminationInFuture)
    );
    assert!(log.is_disqualified(&SigningKey::from_bytes(&[1; 32]).kid().to_hex()));
    // An out-of-range clock is no clock: the log time bounds instead.
    assert_eq!(
        log.attest_at(
            det(Determination::Reinstate, 1, NOW + SKEW + 1),
            &a,
            Some(i64::MAX)
        ),
        Err(AuthorityError::DeterminationInFuture)
    );
}

/// RV2-2, matching Lean `step` (`lastSeq [] = 0 < q`): sequence 0 is never accepted, 1 is.
#[test]
fn the_first_sequence_must_be_positive() {
    let a = attestors();
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    assert_eq!(
        log.attest(det(Determination::Disqualify, 1, 0), &a),
        Err(AuthorityError::StaleDetermination)
    );
    assert_eq!(
        log.attest(det(Determination::Disqualify, 1, 1), &a),
        Ok(Accepted::Appended(1))
    );
}
