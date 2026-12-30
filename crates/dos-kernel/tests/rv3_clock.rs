//! Review round 3 (workstream A, revocation): variants of RV2-1 / RV2-3 that still get through.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::cap::{Right, RightSet};
use dos_authority::mint::{Grant, issue_root};
use dos_authority::{
    Attestors, Determination, DisqualificationNotice, SignedDisqualification, SignedRevocation,
};
use dos_core::sign::SigningKey;
use dos_core::store::{
    KeyStore, RevocationFreshness, RevocationSource, StalenessBound, StoreError,
};
use dos_kernel::RevocationRegistry;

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

struct NoKeys;
impl KeyStore for NoKeys {
    fn verifying_key(&self, _k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(None)
    }
}

/// RV3-1: before the first `observe_now` the registry has no clock and an empty log has no
/// time, so the first determination has no upper bound: one genuine record with a far-future
/// `at_ms` is accepted and the subject's sequence is poisoned (RV2-1 again), and the log time
/// is raised to that value so every later bound is relative to it.
#[test]
fn a_far_future_determination_on_a_fresh_registry_must_be_refused() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let k = SigningKey::from_bytes(&[42; 32]);
    let r = reg.attest(det(Determination::Reinstate, &k, MAX_SAFE));
    assert!(
        r.is_err(),
        "far-future determination accepted with no clock: {r:?}"
    );
}

/// RV3-2: a REFUSED `revoke_holder` / `revoke_anchor` still feeds its caller-supplied `now`
/// into the trusted clock (`judge_time` runs `fetch_max` before any verification), so an
/// in-range far-future `now` on a call that fails pins replica freshness (RV-4 again) and
/// widens the determination bound.
#[test]
fn a_refused_revocation_call_must_not_move_the_trusted_clock() {
    let reg = RevocationRegistry::in_memory(None, None);
    reg.observe_now(NOW);
    let root = SigningKey::from_bytes(&[11u8; 32]);
    let leaf = issue_root(
        &root,
        &Grant {
            subject: "agent:x".into(),
            resources: vec!["tool:*".into()],
            rights: RightSet::of(&[Right::Execute]),
            expires_at_ms: NOW + 86_400_000,
            epoch: 1,
        },
    )
    .unwrap();
    let notice = SignedRevocation::issue(&root, leaf.id(), NOW).unwrap();
    let r = reg.revoke_holder(notice, &[leaf], &NoKeys, MAX_SAFE);
    assert!(r.is_err());
    reg.mark_synced(MAX_SAFE);
    let bound = StalenessBound::new(&reg, 1_000);
    let stale = bound.any_revoked(&["x".into()], NOW + 30 * 86_400_000);
    assert!(
        stale.is_err(),
        "a refused call pinned freshness; synced_at = {:?}",
        reg.synced_at_ms()
    );
}
