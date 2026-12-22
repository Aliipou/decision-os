//! Independent review findings for workstream A (revocation), kernel side.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::{Record, SignedRevocation};
use dos_core::sign::SigningKey;
use dos_core::store::{RevocationFreshness, RevocationSource, StalenessBound};
use dos_kernel::RevocationRegistry;

/// RV-3: a replica `ingest` applies an anchor record WITHOUT verifying the notice signature or
/// that the signer is a trusted anchor. Any party feeding the ingest path can revoke any id.
#[test]
fn ingest_must_verify_a_forged_anchor_record() {
    let reg = RevocationRegistry::in_memory(None, None);
    let attacker = SigningKey::from_bytes(&[0x66; 32]);
    let victim = dos_authority::CapId::from_hex(&"ab".repeat(32)).unwrap();
    let forged = SignedRevocation::issue(&attacker, &victim, 1).unwrap();
    let rec = Record::Anchor { notice: forged };
    let _ = reg.ingest(Record::parse(&rec.to_jcs().unwrap()).unwrap());
    let revoked = reg.any_revoked(&["ab".repeat(32)], 0).unwrap();
    assert!(
        !revoked,
        "unverified record revoked an arbitrary capability id"
    );
}

/// RV-4: `mark_synced` with a far-future time pins the replica "fresh" forever (high-water
/// mark that only moves up), so the staleness bound never fires again.
#[test]
fn mark_synced_future_must_not_disable_the_staleness_bound() {
    let reg = RevocationRegistry::in_memory(None, None);
    reg.mark_synced(i64::MAX);
    let bound = StalenessBound::new(&reg, 1000);
    let _ = reg.synced_at_ms();
    let r = bound.any_revoked(&["aa".repeat(32)], 10_000_000_000_000);
    assert!(
        r.is_err(),
        "replica claimed synced at i64::MAX is fresh forever"
    );
}
