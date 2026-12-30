//! Review round 2 (workstream A, revocation): the trusted-clock high-water mark behind the
//! RV-4 fix (`RevocationRegistry::observe_now` / `mark_synced` / `ingest`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, issue_root};
use dos_authority::{Record, SignedRevocation};
use dos_core::sign::SigningKey;
use dos_core::store::{
    KeyStore, RevocationFreshness, RevocationSource, StalenessBound, StoreError,
};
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

fn leaf() -> SignedCapability {
    issue_root(
        &root(),
        &Grant {
            subject: "agent:x".into(),
            resources: vec!["tool:*".into()],
            rights: RightSet::of(&[Right::Execute]),
            expires_at_ms: NOW + 86_400_000,
            epoch: 1,
        },
    )
    .unwrap()
}

/// RV2-3: `observe_now` takes any value, including one outside the valid time range (a
/// nanosecond timestamp read as milliseconds, a corrupt clock). The minter refuses to let
/// such a value into its high-water mark ("must not poison the high-water mark"); the
/// registry does not. Because the mark never moves back and `mark_synced` is clamped only to
/// it, one bad reading lets the feed pin freshness for ever (the RV-4 attack again): the
/// replica never goes stale.
#[test]
fn an_out_of_range_clock_reading_must_not_pin_replica_freshness() {
    let reg = RevocationRegistry::in_memory(None, None);
    reg.observe_now(i64::MAX);
    reg.mark_synced(i64::MAX);
    let bound = StalenessBound::new(&reg, 1_000);
    // A month later by the honest clock, no real sync has happened since.
    let r = bound.any_revoked(&["x".into()], NOW + 30 * 86_400_000);
    assert!(
        r.is_err(),
        "synced_at = {:?}: the replica claims to be fresh a month after its last real sync",
        reg.synced_at_ms()
    );
}

/// RV2-4: the same out-of-range reading also turns `ingest` of every holder / anchor record
/// into a refusal (the entry's acceptance time cannot be encoded), so revocations fed to a
/// replica are lost until restart.
#[test]
fn an_out_of_range_clock_reading_must_not_block_ingest_of_a_revocation() {
    let target = leaf();
    let reg = RevocationRegistry::in_memory(None, None).with_keys(Arc::new(RootKeys));
    reg.observe_now(NOW);
    reg.observe_now(i64::MAX);
    let notice = SignedRevocation::issue(&root(), target.id(), NOW).unwrap();
    let r = reg.ingest(Record::Anchor { notice });
    assert!(r.is_ok(), "genuine anchor revocation refused: {r:?}");
    assert_eq!(reg.any_revoked(&[target.id().to_hex()], NOW), Ok(true));
}
