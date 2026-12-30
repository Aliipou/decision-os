//! Review round 4 fixes (workstream A, revocation, RV4-1): the trusted clock moves only on
//! an appended record, and no sequence of accepted calls can move it past the host wall
//! clock plus the skew.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::{SystemTime, UNIX_EPOCH};

use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, issue_root};
use dos_authority::{
    Accepted, Attestors, Determination, DisqualificationNotice, SignedDisqualification,
    SignedRevocation,
};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_kernel::RevocationRegistry;

const NOW: i64 = 1_700_000_000_000;
const SKEW: i64 = 300_000;

fn root() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}
struct RootKeys;
impl KeyStore for RootKeys {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == root().kid().to_hex()).then(|| root().verifying_key().to_bytes()))
    }
}
fn att(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[200 + n; 32])
}
fn attestors() -> Attestors {
    Attestors::new(vec![att(1).verifying_key(), att(2).verifying_key()], 2).unwrap()
}
fn wall_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}
fn leaf(subject: &str, now: i64) -> SignedCapability {
    issue_root(
        &root(),
        &Grant {
            subject: subject.into(),
            resources: vec!["tool:*".into()],
            rights: RightSet::of(&[Right::Execute]),
            expires_at_ms: now + 10 * 86_400_000,
            epoch: 1,
        },
    )
    .unwrap()
}
fn reinstate(at_ms: i64) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: Determination::Reinstate,
            subject: SigningKey::from_bytes(&[42; 32]).kid(),
            evidence: [9; 32],
            at_ms,
        },
        &[&att(1), &att(2)],
    )
    .unwrap()
}

/// Many DISTINCT valid revocations, each with a `now` just under the relative bound, cannot
/// walk the trusted clock past the host wall clock plus the skew: the absolute anchor
/// refuses every `now` beyond it, so a determination 10 h ahead of real time is refused.
#[test]
fn distinct_revocations_cannot_walk_the_clock_past_the_wall_clock() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let start = wall_ms();
    reg.observe_now(start);
    let mut now = start;
    let mut appended = 0;
    let mut refused = 0;
    for i in 0..120 {
        now += 299_000;
        let c = leaf(&format!("agent:{i}"), start);
        let n = SignedRevocation::issue(&root(), c.id(), start).unwrap();
        match reg.revoke_holder(n, std::slice::from_ref(&c), &RootKeys, now) {
            Ok(Accepted::Appended(_)) => appended += 1,
            Ok(other) => panic!("a distinct revocation was not appended: {other:?}"),
            Err(_) => refused += 1,
        }
    }
    // Only the first `now` (start + 299 s) is within wall + 5 min.
    assert!(appended >= 1, "no revocation was accepted at all");
    assert!(refused >= 118, "only {refused} of 120 were refused");
    let r = reg.attest(reinstate(start + 10 * 3_600_000));
    assert!(r.is_err(), "determination 10h ahead accepted: {r:?}");
}

/// The same walk without any `observe_now`: before the first reading the host wall clock
/// is the only anchor, and it holds too.
#[test]
fn distinct_revocations_cannot_walk_the_clock_without_observe_now() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let start = wall_ms();
    let mut now = start;
    for i in 0..120 {
        now += 299_000;
        let c = leaf(&format!("agent:{i}"), start);
        let n = SignedRevocation::issue(&root(), c.id(), start).unwrap();
        let _ = reg.revoke_holder(n, std::slice::from_ref(&c), &RootKeys, now);
    }
    let r = reg.attest(reinstate(start + 10 * 3_600_000));
    assert!(r.is_err(), "determination 10h ahead accepted: {r:?}");
}

/// A replay that is accepted as `AlreadyInEffect` appends nothing and moves nothing: the
/// high-water mark stays at `NOW`, so a determination one past `NOW + skew` is refused.
#[test]
fn an_already_in_effect_replay_does_not_move_the_mark() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    reg.observe_now(NOW);
    let c = leaf("agent:x", NOW);
    let n = SignedRevocation::issue(&root(), c.id(), NOW).unwrap();
    let first = reg.revoke_holder(n.clone(), std::slice::from_ref(&c), &RootKeys, NOW);
    assert!(matches!(first, Ok(Accepted::Appended(_))), "{first:?}");
    let replay = reg.revoke_holder(n, std::slice::from_ref(&c), &RootKeys, NOW + 299_000);
    assert!(
        matches!(replay, Ok(Accepted::AlreadyInEffect(_))),
        "{replay:?}"
    );
    let r = reg.attest(reinstate(NOW + SKEW + 1));
    assert!(r.is_err(), "the replay moved the mark: {r:?}");
    // At the edge of the unmoved mark it is still accepted.
    let r = reg.attest(reinstate(NOW + SKEW));
    assert!(r.is_ok(), "{r:?}");
}

/// An appended record does move the mark (the fix is not "never raise").
#[test]
fn an_appended_revocation_moves_the_mark() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    reg.observe_now(NOW);
    let c = leaf("agent:x", NOW);
    let n = SignedRevocation::issue(&root(), c.id(), NOW).unwrap();
    let r = reg.revoke_holder(n, std::slice::from_ref(&c), &RootKeys, NOW + 200_000);
    assert!(matches!(r, Ok(Accepted::Appended(_))), "{r:?}");
    let r = reg.attest(reinstate(NOW + 200_000 + SKEW));
    assert!(
        r.is_ok(),
        "the appended record did not move the mark: {r:?}"
    );
}
