//! Red-team (workstream D): the install `seq` high-water mark lives only in memory. After a
//! restart (a fresh registry for the same owner) a record the owner already superseded and
//! revoked is accepted again, so whoever holds the old bytes can reinstall a revoked policy.
#![allow(clippy::unwrap_used)]

use dos_core::sign::{Domain, SigningKey};
use dos_decision::install::{
    INSTALL_TYPE, PolicyRegistry, REVOKE_TYPE, policy_digest, record_bytes,
};

const OLD: &str = "profile = \"open\"\n";

fn owner() -> SigningKey {
    SigningKey::from_bytes(&[71; 32])
}

fn rec(kind: &str, text: &str, seq: u64) -> (Vec<u8>, String) {
    let b = record_bytes(kind, &owner().kid().to_hex(), &policy_digest(text), seq, 1).unwrap();
    let s = owner().sign(Domain::Consent, &b).to_hex();
    (b, s)
}

#[test]
fn revoked_install_cannot_be_replayed_after_restart() {
    let (ib, is) = rec(INSTALL_TYPE, OLD, 1);
    let (rb, rs) = rec(REVOKE_TYPE, OLD, 2);
    let mut before = PolicyRegistry::for_owner(&owner().verifying_key().to_bytes()).unwrap();
    before.install(&ib, &is, OLD).unwrap();
    before.revoke(&rb, &rs).unwrap();
    assert!(before.active().is_none());
    // In-process the replay is refused (the existing test). Now "restart".
    let mut after = PolicyRegistry::for_owner(&owner().verifying_key().to_bytes()).unwrap();
    let replay = after.install(&ib, &is, OLD);
    assert!(
        replay.is_err(),
        "the owner's revoked install (seq 1, revoked at seq 2) was accepted again after restart"
    );
}
