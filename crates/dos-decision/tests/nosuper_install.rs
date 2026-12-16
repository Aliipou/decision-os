//! Workstream D (design/nosuper.md, J4-26): policy is owner-installed and owner-revocable;
//! an operator-pushed policy, an operator revoke ("freeze") and a replayed install are refused.
#![allow(clippy::unwrap_used)]

use dos_core::sign::{Domain, SigningKey};
use dos_decision::install::{
    INSTALL_TYPE, InstallError, PolicyRegistry, REVOKE_TYPE, policy_digest, record_bytes,
};

const POLICY: &str = "profile = \"strict\"\n";
const OPEN: &str = "profile = \"open\"\n";

fn owner() -> SigningKey {
    SigningKey::from_bytes(&[71; 32])
}
fn operator() -> SigningKey {
    SigningKey::from_bytes(&[72; 32])
}

fn rec(
    signer: &SigningKey,
    named: &SigningKey,
    kind: &str,
    text: &str,
    seq: u64,
) -> (Vec<u8>, String) {
    let b = record_bytes(kind, &named.kid().to_hex(), &policy_digest(text), seq, 1).unwrap();
    let s = signer.sign(Domain::Consent, &b).to_hex();
    (b, s)
}

fn reg() -> PolicyRegistry {
    PolicyRegistry::for_owner(&owner().verifying_key().to_bytes()).unwrap()
}

#[test]
fn owner_installs_and_revokes() {
    let mut r = reg();
    assert!(r.active().is_none());
    let (b, s) = rec(&owner(), &owner(), INSTALL_TYPE, POLICY, 1);
    r.install(&b, &s, POLICY).unwrap();
    assert_eq!(
        r.active().map(|(d, _)| d.to_string()),
        Some(policy_digest(POLICY))
    );
    let (b, s) = rec(&owner(), &owner(), REVOKE_TYPE, POLICY, 2);
    r.revoke(&b, &s).unwrap();
    assert!(r.active().is_none());
}

#[test]
fn operator_pushed_policy_is_refused() {
    let mut r = reg();
    // Operator signs a record naming itself.
    let (b, s) = rec(&operator(), &operator(), INSTALL_TYPE, OPEN, 1);
    assert_eq!(r.install(&b, &s, OPEN), Err(InstallError::NotOwner));
    // Operator signs a record naming the owner.
    let (b, s) = rec(&operator(), &owner(), INSTALL_TYPE, OPEN, 1);
    assert_eq!(r.install(&b, &s, OPEN), Err(InstallError::BadSignature));
    assert!(r.active().is_none());
}

#[test]
fn operator_cannot_revoke_or_freeze_the_owners_policy() {
    let mut r = reg();
    let (b, s) = rec(&owner(), &owner(), INSTALL_TYPE, POLICY, 1);
    r.install(&b, &s, POLICY).unwrap();
    let (b, s) = rec(&operator(), &owner(), REVOKE_TYPE, POLICY, 9);
    assert_eq!(r.revoke(&b, &s), Err(InstallError::BadSignature));
    let (b, s) = rec(&operator(), &operator(), REVOKE_TYPE, POLICY, 9);
    assert_eq!(r.revoke(&b, &s), Err(InstallError::NotOwner));
    assert!(r.active().is_some());
}

#[test]
fn owner_signed_install_binds_the_exact_text_and_no_replay() {
    let mut r = reg();
    let (b, s) = rec(&owner(), &owner(), INSTALL_TYPE, POLICY, 1);
    // A different text under the owner's record.
    assert_eq!(r.install(&b, &s, OPEN), Err(InstallError::DigestMismatch));
    r.install(&b, &s, POLICY).unwrap();
    let (rb, rs) = rec(&owner(), &owner(), REVOKE_TYPE, POLICY, 2);
    r.revoke(&rb, &rs).unwrap();
    // The old install record replayed after the revoke (rollback).
    assert_eq!(r.install(&b, &s, POLICY), Err(InstallError::StaleSeq));
    // A revoke record used as an install.
    let (b3, s3) = rec(&owner(), &owner(), REVOKE_TYPE, POLICY, 3);
    assert_eq!(r.install(&b3, &s3, POLICY), Err(InstallError::WrongType));
    assert!(r.active().is_none());
    // Extra member ("freeze": true) is refused even when otherwise valid-looking.
    let (b4, _) = rec(&owner(), &owner(), INSTALL_TYPE, POLICY, 4);
    let padded = String::from_utf8(b4)
        .unwrap()
        .replacen('{', "{\"freeze\":true,", 1);
    let s4 = owner().sign(Domain::Consent, padded.as_bytes()).to_hex();
    assert_eq!(
        r.install(padded.as_bytes(), &s4, POLICY),
        Err(InstallError::Malformed)
    );
}

#[test]
fn signature_in_another_domain_is_refused() {
    let mut r = reg();
    let (b, _) = rec(&owner(), &owner(), INSTALL_TYPE, POLICY, 1);
    let s = owner().sign(Domain::Decision, &b).to_hex();
    assert_eq!(r.install(&b, &s, POLICY), Err(InstallError::BadSignature));
}

#[test]
fn a_record_with_an_already_used_seq_is_refused() {
    let mut r = reg();
    let (b, s) = rec(&owner(), &owner(), INSTALL_TYPE, POLICY, 5);
    r.install(&b, &s, POLICY).unwrap();
    // The same install again, and a revoke reusing seq 5: both refused.
    assert_eq!(r.install(&b, &s, POLICY), Err(InstallError::StaleSeq));
    let (rb, rs) = rec(&owner(), &owner(), REVOKE_TYPE, POLICY, 5);
    assert_eq!(r.revoke(&rb, &rs), Err(InstallError::StaleSeq));
    assert!(r.active().is_some());
}