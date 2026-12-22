//! Tests added for mutants that cargo-mutants found surviving (.github/workflows/mutants.yml).
//! Each test names the mutant(s) it kills. Existing tests are unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;

use dos_authority::AuthorityError as E;
use dos_authority::cap::{
    Capability, MAX_CHAIN_BYTES, MAX_LINK_BYTES, MAX_SAFE_INTEGER, Right, RightSet,
    SignedCapability, chain_to_jcs, parse_chain,
};
use dos_authority::pdp::canonicalize_external;
use dos_authority::revocation::{MAX_NOTICE_BYTES, SignedRevocation};
use dos_core::canon::{self, Value};
use dos_core::verdict::Verdict;

fn cap_member(link: &Value) -> Value {
    let Value::Object(top) = link else { panic!() };
    top.iter().find(|(k, _)| k == "cap").unwrap().1.clone()
}

fn pad(mut bytes: Vec<u8>, len: usize) -> Vec<u8> {
    assert!(bytes.len() <= len, "fixture already longer than {len}");
    bytes.resize(len, b' ');
    bytes
}

/// Kills cap.rs `RightSet::all -> Default`, `RightSet::bits -> 0 / 1`, and the three
/// `RightSet::without` mutants (`& -> |`, `& -> ^`, `delete !`, `-> Default`).
#[test]
fn right_set_all_without_and_bits() {
    let all = RightSet::all();
    for r in Right::ALL {
        assert!(all.contains(r), "all() lacks {}", r.as_str());
    }
    assert_eq!(all.bits().count_ones(), 8);
    assert_eq!(RightSet::EMPTY.bits(), 0);
    assert_eq!(RightSet::of(&[Right::Read]).bits().count_ones(), 1);
    for r in Right::ALL {
        let w = all.without(r);
        assert!(!w.contains(r), "without({}) still holds it", r.as_str());
        for o in Right::ALL.into_iter().filter(|o| *o != r) {
            assert!(
                w.contains(o),
                "without({}) dropped {}",
                r.as_str(),
                o.as_str()
            );
        }
        assert!(RightSet::EMPTY.without(r).is_empty());
    }
}

/// Kills cap.rs `uint_value: replace > with == / >=`: 2^53-1 is encodable.
#[test]
fn max_safe_integer_expiry_and_epoch_round_trip() {
    let max = i64::try_from(MAX_SAFE_INTEGER).unwrap();
    let l = forge(
        &root(),
        "agent:x",
        &["tool:x"],
        &X,
        max,
        MAX_SAFE_INTEGER,
        None,
    );
    let back = SignedCapability::parse(&l.to_jcs().unwrap()).unwrap();
    assert_eq!(back.capability().expires_at_ms(), max);
    assert_eq!(back.capability().epoch(), MAX_SAFE_INTEGER);
}

/// Kills cap.rs `Capability::from_value`: `> -> == / >=` on the rights count (all eight
/// rights are a valid set) and `|| -> &&` (rights out of order are refused).
#[test]
fn capability_rights_list_bounds_and_order() {
    let l = forge(&root(), "agent:x", &["tool:x"], &Right::ALL, FAR, 1, None);
    let body = cap_member(&link_value(&l));
    assert!(
        Capability::from_value(&body).is_ok(),
        "all eight rights must decode"
    );

    let l = forge(
        &root(),
        "agent:x",
        &["tool:x"],
        &[Right::Execute, Right::Read],
        FAR,
        1,
        None,
    );
    let mut v = link_value(&l);
    set_body(&mut v, "rights", arr(&["read", "execute"]));
    assert_eq!(
        Capability::from_value(&cap_member(&v)).unwrap_err(),
        E::BadValue
    );
}

/// Kills cap.rs:499 `|| -> &&` in SignedCapability::from_value: a link object with a
/// duplicated known member (only constructible as a Value) is refused.
#[test]
fn signed_capability_refuses_extra_known_member() {
    let l = forge(&root(), "agent:x", &["tool:x"], &X, FAR, 1, None);
    let mut v = link_value(&l);
    let Value::Object(top) = &mut v else { panic!() };
    let sig = top.iter().find(|(k, _)| k == "sig").unwrap().clone();
    top.push(sig);
    assert_eq!(SignedCapability::from_value(&v).unwrap_err(), E::BadShape);
}

/// Kills cap.rs:504 `> -> == / >=` on MAX_LINK_BYTES in from_value: a body of exactly the
/// limit is decoded (and refused for its oversize subject), one byte more is TooLarge.
#[test]
fn link_body_size_limit_is_inclusive() {
    let l = forge(&root(), "agent:x", &["tool:x"], &X, FAR, 1, None);
    let base = link_value(&l);
    let body_len = |v: &Value| canon::to_jcs(&cap_member(v)).unwrap().len();
    let mut v = base.clone();
    set_body(&mut v, "subject", s(""));
    let grow = MAX_LINK_BYTES - body_len(&v);
    let mut at = base.clone();
    set_body(&mut at, "subject", s(&"a".repeat(grow)));
    assert_eq!(body_len(&at), MAX_LINK_BYTES);
    assert_eq!(SignedCapability::from_value(&at).unwrap_err(), E::BadValue);
    let mut over = base;
    set_body(&mut over, "subject", s(&"a".repeat(grow + 1)));
    assert_eq!(
        SignedCapability::from_value(&over).unwrap_err(),
        E::TooLarge
    );
}

/// Kills cap.rs:522 (SignedCapability::parse) and :546 (parse_chain) `> -> >=`: inputs of
/// exactly the byte limit (valid JSON plus whitespace) decode.
#[test]
fn parse_byte_limits_are_inclusive() {
    let l = forge(&root(), "agent:x", &["tool:x"], &X, FAR, 1, None);
    let one = pad(l.to_jcs().unwrap(), MAX_LINK_BYTES);
    assert!(SignedCapability::parse(&one).is_ok());
    let mut more = one;
    more.push(b' ');
    assert_eq!(SignedCapability::parse(&more).unwrap_err(), E::TooLarge);

    let chain = pad(chain_to_jcs(&chain3()).unwrap(), MAX_CHAIN_BYTES);
    assert_eq!(parse_chain(&chain).unwrap().len(), 3);
    let mut more = chain;
    more.push(b' ');
    assert_eq!(parse_chain(&more).unwrap_err(), E::TooLarge);
}

/// Kills pdp.rs `type_name -> "" / "xyzzy"` and the `!r.is_empty()` match guard -> true.
#[test]
fn external_authority_reasons() {
    let out = canonicalize_external("prov", &n(3.0));
    assert_eq!(out.verdict, Verdict::Deny);
    assert!(
        out.reason.contains("malformed authority output: number"),
        "{}",
        out.reason
    );
    let out = canonicalize_external("prov", &Value::Bool(true));
    assert!(
        out.reason.contains("malformed authority output: bool"),
        "{}",
        out.reason
    );

    let obj = Value::Object(vec![
        ("verdict".to_string(), s("ALLOW")),
        ("reason".to_string(), s("")),
    ]);
    let out = canonicalize_external("prov", &obj);
    assert_eq!(out.verdict, Verdict::Allow);
    assert_eq!(
        out.reason, "prov: allow",
        "an empty reason falls back to provider: verdict"
    );
}

/// Kills revocation.rs:21 `* -> +` (MAX_NOTICE_BYTES) and :115 `> -> == / >=` in parse.
#[test]
fn notice_byte_limit_is_four_kib_inclusive() {
    assert_eq!(MAX_NOTICE_BYTES, 4096);
    let target = *chain3()[2].id();
    let n = SignedRevocation::issue(&root(), &target, NOW).unwrap();
    let at = pad(n.to_jcs().unwrap(), 4096);
    assert_eq!(
        SignedRevocation::parse(&at).unwrap().notice().target,
        target
    );
    let mut over = at;
    over.push(b' ');
    assert_eq!(SignedRevocation::parse(&over).unwrap_err(), E::TooLarge);
}

/// Kills revocation.rs:61 `> -> == / >=`: revoked_at_ms = 2^53-1 decodes.
#[test]
fn notice_max_safe_time_decodes() {
    let max = i64::try_from(MAX_SAFE_INTEGER).unwrap();
    let target = *chain3()[2].id();
    let n = SignedRevocation::issue(&root(), &target, max).unwrap();
    let back = SignedRevocation::parse(&n.to_jcs().unwrap()).unwrap();
    assert_eq!(back.notice().revoked_at_ms, max);
}

/// Kills revocation.rs:169 `delete match arm KidMismatch`: a trusted key whose kid is not
/// the notice's kid is KidMismatch, not BadSignature.
#[test]
fn notice_verified_with_wrong_key_is_kid_mismatch() {
    let target = *chain3()[2].id();
    let n = SignedRevocation::issue(&root(), &target, NOW).unwrap();
    let keys = Keys {
        keys: vec![],
        fail: false,
        raw: vec![(kid_of(&root()), key(5).verifying_key().to_bytes())],
    };
    assert_eq!(n.verify(&keys, NOW).unwrap_err(), E::KidMismatch);
    assert!(n.verify(&Keys::trusting(&[&root()]), NOW).is_ok());
}
