//! Review round 3 fixes (workstream A, revocation): the E13.3 bound on a caller's `now`
//! follows the monotonic time elapsed since the trusted clock last moved.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_authority::SignedRevocation;
use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, delegate, issue_root};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_kernel::RevocationRegistry;

const NOW: i64 = 1_700_000_000_000;
const SKEW: i64 = 300_000;

fn root() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn chain() -> Vec<SignedCapability> {
    let g = |s: &str, r: &[Right]| Grant {
        subject: s.into(),
        resources: vec!["tool:*".into()],
        rights: RightSet::of(r),
        expires_at_ms: NOW + 86_400_000,
        epoch: 1,
    };
    let dx = [Right::Delegate, Right::Execute];
    let c0 = issue_root(&root(), &g(&key(1).kid().to_hex(), &dx)).unwrap();
    let c1 = delegate(&c0, &key(1), &g("agent:x", &[Right::Execute]), NOW).unwrap();
    vec![c0, c1]
}

struct RootKeys;
impl KeyStore for RootKeys {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == root().kid().to_hex()).then(|| root().verifying_key().to_bytes()))
    }
}

#[test]
fn the_e13_3_bound_grows_with_monotonic_time_since_the_clock_moved() {
    let c = chain();
    let reg = RevocationRegistry::in_memory(None, None);
    reg.observe_now(NOW);
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    // 1 s past NOW + SKEW, but 1.5 s have passed since the clock last moved.
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    let r = reg.revoke_holder(n, &c, &RootKeys, NOW + SKEW + 1_000);
    assert!(r.is_ok(), "{r:?}");
}
