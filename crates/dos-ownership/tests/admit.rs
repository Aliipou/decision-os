//! Admission against `dos_authority::TrustAnchors`: every refusal of the design table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::OwnerKind;
use dos_ownership::{OwnershipError as E, admit};

#[test]
fn human_self_title_is_admitted() {
    let a = admit(title("file:*", 1), &Anchors::standard(), NOW).unwrap();
    assert_eq!(a.record().owner, human(1));
}

#[test]
fn machine_title_signed_by_human_is_admitted() {
    assert!(admit(machine_title("db:*", 1, 4), &Anchors::standard(), NOW).is_ok());
}

#[test]
fn store_error_refuses() {
    let mut a = Anchors::standard();
    a.fail = true;
    assert_eq!(
        admit(title("x", 1), &a, NOW).map(|_| ()),
        Err(E::StoreUnavailable)
    );
}

#[test]
fn untrusted_signer_refuses() {
    let mut r = title("x", 1);
    r.owner = kid(77);
    r.signer = kid(77);
    assert_eq!(
        admit(r, &Anchors::standard(), NOW).map(|_| ()),
        Err(E::UntrustedSigner)
    );
}

#[test]
fn machine_anchor_cannot_sign() {
    let mut r = title("x", 1);
    r.owner = kid(50);
    r.signer = kid(50);
    assert_eq!(
        admit(r, &Anchors::standard(), NOW).map(|_| ()),
        Err(E::MachineSigner)
    );
    let mut m = machine_title("x", 1, 1);
    m.signer = kid(50);
    assert_eq!(
        admit(m, &Anchors::standard(), NOW).map(|_| ()),
        Err(E::MachineSigner)
    );
}

#[test]
fn pattern_outside_anchor_domain_refuses() {
    let a = Anchors::with_domain(1, &["file:/home/1/*"]);
    assert!(admit(title("file:/home/1/docs/*", 1), &a, NOW).is_ok());
    assert_eq!(
        admit(title("file:/home/*", 1), &a, NOW).map(|_| ()),
        Err(E::OutsideDomain)
    );
    assert_eq!(
        admit(title("*", 1), &a, NOW).map(|_| ()),
        Err(E::OutsideDomain)
    );
}

#[test]
fn empty_or_bad_domain_refuses() {
    let a = Anchors::with_domain(1, &[]);
    assert_eq!(
        admit(title("x", 1), &a, NOW).map(|_| ()),
        Err(E::OutsideDomain)
    );
    let b = Anchors::with_domain(1, &["a*b"]);
    assert_eq!(
        admit(title("a", 1), &b, NOW).map(|_| ()),
        Err(E::OutsideDomain)
    );
}

#[test]
fn human_record_must_be_self_title() {
    let mut r = title("x", 1);
    r.signer = human(2);
    assert_eq!(
        admit(r, &Anchors::standard(), NOW).map(|_| ()),
        Err(E::NotSelfTitle)
    );
}

#[test]
fn machine_record_naming_a_human_anchor_refuses() {
    let mut m = machine_title("x", 1, 1);
    m.owner = human(2);
    assert_eq!(
        admit(m, &Anchors::standard(), NOW).map(|_| ()),
        Err(E::KindMismatch)
    );
    let mut s = machine_title("x", 1, 1);
    s.owner = human(1);
    assert_eq!(
        admit(s, &Anchors::standard(), NOW).map(|_| ()),
        Err(E::KindMismatch)
    );
}

#[test]
fn bad_records_refuse() {
    let anchors = Anchors::standard();
    let cases = {
        let mut v = Vec::new();
        let mut r = title("", 1);
        v.push(r.clone());
        r = title("a*b", 1);
        v.push(r.clone());
        r = title(&"x".repeat(257), 1);
        v.push(r.clone());
        r = title("x", 1);
        r.owner = "ZZ".to_string();
        r.signer = "ZZ".to_string();
        v.push(r.clone());
        r = title("x", 1);
        r.owner = r.owner.to_uppercase();
        r.signer = r.signer.to_uppercase();
        v.push(r.clone());
        r = title("x", 1);
        r.not_before_ms = 5;
        r.expires_at_ms = 5;
        v.push(r.clone());
        r = title("x", 1);
        r.not_before_ms = -1;
        v.push(r.clone());
        r = title("x", 1);
        r.expires_at_ms = i64::MAX;
        v.push(r.clone());
        r = title("x", 1);
        r.epoch = u64::MAX;
        v.push(r.clone());
        v
    };
    for c in cases {
        assert_eq!(
            admit(c.clone(), &anchors, NOW).map(|_| ()),
            Err(E::BadRecord),
            "{c:?}"
        );
    }
}

#[test]
fn kinds_are_reused_from_dos_authority() {
    let r = title("x", 1);
    assert_eq!(r.kind, OwnerKind::Human);
}
