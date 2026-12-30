//! Round 4 (workstream A): the E13.3 bound is relative to a high-water mark the caller moves.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::cap::{Right, RightSet};
use dos_authority::mint::{Grant, issue_root};
use dos_authority::{
    Attestors, Determination, DisqualificationNotice, SignedDisqualification, SignedRevocation,
};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_kernel::RevocationRegistry;

const NOW: i64 = 1_700_000_000_000;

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

/// Replaying one already-accepted revocation (`AlreadyInEffect`, nothing appended) with a
/// `now` just under hw + 5 min raises the high-water mark each time, so a caller walks the
/// trusted clock arbitrarily far ahead of real time. A determination 10 hours ahead is then
/// accepted although the real clock has not moved.
#[test]
fn a_caller_cannot_walk_the_trusted_clock_ahead_by_replaying_a_revocation() {
    let atts = Attestors::new(vec![att(1).verifying_key(), att(2).verifying_key()], 2).unwrap();
    let reg = RevocationRegistry::in_memory(Some(atts), None);
    reg.observe_now(NOW);
    let leaf = issue_root(
        &root(),
        &Grant {
            subject: "agent:x".into(),
            resources: vec!["tool:*".into()],
            rights: RightSet::of(&[Right::Execute]),
            expires_at_ms: NOW + 10 * 86_400_000,
            epoch: 1,
        },
    )
    .unwrap();
    let notice = SignedRevocation::issue(&root(), leaf.id(), NOW).unwrap();
    let mut now = NOW;
    for _ in 0..120 {
        now += 299_000;
        let _ = reg.revoke_holder(notice.clone(), std::slice::from_ref(&leaf), &RootKeys, now);
    }
    // 120 * 299 s is about 10 h ahead of real time (real elapsed: milliseconds).
    let subject = SigningKey::from_bytes(&[42; 32]);
    let d = SignedDisqualification::issue(
        DisqualificationNotice {
            determination: Determination::Reinstate,
            subject: subject.kid(),
            evidence: [9; 32],
            at_ms: NOW + 10 * 3_600_000,
        },
        &[&att(1), &att(2)],
    )
    .unwrap();
    let r = reg.attest(d);
    assert!(
        r.is_err(),
        "determination 10h ahead accepted after walking the clock: {r:?}"
    );
}
