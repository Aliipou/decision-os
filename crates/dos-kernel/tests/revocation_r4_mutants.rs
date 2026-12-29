//! Review round 4 (workstream A, revocation): kills the cargo-mutants survivor
//! `replace < with <= in RevocationRegistry::raise`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::SignedRevocation;
use dos_authority::cap::{Right, RightSet};
use dos_authority::mint::{Grant, issue_root};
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

/// A reading equal to the mark does not move it, so it must not restart the monotonic
/// elapsed time either. 1.5 s after the mark moved, a `now` 1 s past mark + skew is still
/// within the bound.
#[test]
fn an_equal_reading_does_not_restart_the_elapsed_time() {
    let reg = RevocationRegistry::in_memory(None, None);
    reg.observe_now(NOW);
    std::thread::sleep(std::time::Duration::from_millis(1_500));
    reg.observe_now(NOW);
    let c = issue_root(
        &root(),
        &Grant {
            subject: "agent:x".into(),
            resources: vec!["tool:*".into()],
            rights: RightSet::of(&[Right::Execute]),
            expires_at_ms: NOW + 86_400_000,
            epoch: 1,
        },
    )
    .unwrap();
    let n = SignedRevocation::issue(&root(), c.id(), NOW).unwrap();
    let r = reg.revoke_holder(n, std::slice::from_ref(&c), &RootKeys, NOW + SKEW + 1_000);
    assert!(r.is_ok(), "{r:?}");
}
