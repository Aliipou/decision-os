//! E16 (APS draft-04 section 4.2): the validity interval `[not_before_ms, expires_at_ms)`
//! and the `remaining` delegation budget, capability format v2. Each check has a test that
//! asserts its exact refusal code, so removing the check fails here (status/e16-aps.md,
//! mutation table). Attack cases are permanent red-team tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::{MAX_CHAIN_LEN, MAX_REMAINING, SignedCapability};
use dos_authority::mint::{delegate, issue_root};
use dos_authority::{AuthorityError as E, BuiltinPdp, Request, verify_chain};
use dos_core::canon::{self, Value};
use dos_core::sign::Domain;
use dos_core::verdict::Verdict;

fn verify_at(chain: &[SignedCapability], now: i64) -> Result<(), E> {
    verify_chain(chain, &Keys::trusting(&[&root()]), &Revs::clean(), now).map(|_| ())
}

/// root(nb, rem) -> key(1)'s child (nb, rem) on `tool:a`, both expiring at FAR.
fn pair(p_nb: i64, p_rem: u8, c_nb: i64, c_rem: u8) -> Vec<SignedCapability> {
    let a = key(1);
    let p = forge_full(
        &root(),
        &kid_of(&a),
        &["tool:*"],
        &DX,
        p_nb,
        FAR,
        1,
        p_rem,
        None,
    );
    let c = forge_full(
        &a,
        "agent:x",
        &["tool:a"],
        &X,
        c_nb,
        FAR,
        1,
        c_rem,
        Some(&p),
    );
    vec![p, c]
}

// ---- interval: every link must satisfy not_before <= now < expires ----

#[test]
fn not_before_boundary_is_inclusive() {
    let c = pair(NOW, 1, NOW, 0);
    assert_eq!(verify_at(&c, NOW), Ok(()));
    assert_eq!(verify_at(&c, NOW - 1), Err(E::NotYetValid));
}

#[test]
fn not_yet_valid_root_refused() {
    // The child starts with its parent (attenuation passes), so only liveness refuses.
    let c = pair(NOW + 1, 1, NOW + 1, 0);
    assert_eq!(verify_at(&c, NOW), Err(E::NotYetValid));
    assert_eq!(verify_at(&c, NOW + 1), Ok(()));
}

#[test]
fn not_yet_valid_root_alone_refused() {
    let r = forge_full(
        &root(),
        "agent:x",
        &["tool:a"],
        &X,
        NOW + 1,
        FAR,
        1,
        0,
        None,
    );
    assert_eq!(err(std::slice::from_ref(&r)), E::NotYetValid);
    assert_eq!(verify_at(&[r], NOW + 1), Ok(()));
}

#[test]
fn not_yet_valid_leaf_refused() {
    let c = pair(0, 1, NOW + 1, 0);
    assert_eq!(err(&c), E::NotYetValid);
}

#[test]
fn not_yet_valid_middle_link_refused() {
    let (a, b) = (key(1), key(2));
    let r = forge_full(&root(), &kid_of(&a), &["tool:*"], &DX, 0, FAR, 1, 5, None);
    let m = forge_full(
        &a,
        &kid_of(&b),
        &["tool:*"],
        &DX,
        NOW + 1,
        FAR,
        1,
        4,
        Some(&r),
    );
    let l = forge_full(&b, "agent:x", &["tool:a"], &X, NOW + 1, FAR, 1, 3, Some(&m));
    assert_eq!(err(&[r.clone(), m.clone(), l.clone()]), E::NotYetValid);
    assert_eq!(verify_at(&[r, m, l], NOW + 1), Ok(()));
}

#[test]
fn expired_wins_over_not_yet_valid() {
    // Both liveness failures at once: the stable order reports `expired` first.
    let r = forge_full(
        &root(),
        "agent:x",
        &["tool:a"],
        &X,
        NOW + 5,
        NOW,
        1,
        0,
        None,
    );
    assert_eq!(err(&[r]), E::Expired);
}

#[test]
fn child_starting_before_parent_refused_even_when_both_live() {
    // Liveness alone would accept this (both started before NOW); attenuation must refuse.
    let c = pair(NOW - 10, 1, NOW - 20, 0);
    assert_eq!(err(&c), E::NotBeforeLowered);
}

#[test]
fn child_starting_later_than_parent_accepted() {
    assert_eq!(verify_at(&pair(NOW - 20, 1, NOW - 10, 0), NOW), Ok(()));
}

#[test]
fn not_before_is_signed() {
    // Moving the start of a signed link (to make it live earlier) breaks its signature.
    let c = pair(NOW + 1, 1, NOW + 1, 0);
    let mut v = link_value(&c[0]);
    set_body(&mut v, "not_before_ms", n(0.0));
    let forged = reparse(&v).unwrap();
    assert_eq!(err(&[forged, c[1].clone()]), E::BadSignature);
}

// ---- depth: parent.remaining >= 1, child.remaining <= parent.remaining - 1 ----

#[test]
fn exhausted_parent_cannot_delegate() {
    assert_eq!(err(&pair(0, 0, 0, 0)), E::DepthExhausted);
}

#[test]
fn child_budget_equal_to_parent_refused() {
    assert_eq!(err(&pair(0, 3, 0, 3)), E::DepthExtended);
}

#[test]
fn child_budget_above_parent_refused() {
    assert_eq!(err(&pair(0, 3, 0, 4)), E::DepthExtended);
    assert_eq!(err(&pair(0, 1, 0, MAX_REMAINING)), E::DepthExtended);
}

#[test]
fn child_budget_below_parent_accepted() {
    assert_eq!(verify(&pair(0, 3, 0, 2)).map(|_| ()), Ok(()));
    assert_eq!(verify(&pair(0, 3, 0, 0)).map(|_| ()), Ok(()));
    assert_eq!(verify(&pair(0, 1, 0, 0)).map(|_| ()), Ok(()));
}

#[test]
fn leaf_with_zero_budget_still_grants() {
    // `remaining` limits delegation, not use: a leaf with 0 is a valid authority.
    let c = pair(0, 1, 0, 0);
    let pdp = BuiltinPdp::default();
    let r = Request {
        actor: "agent:x",
        resource: "tool:a",
        rights: rights(&X),
        tool: None,
        purpose: None,
        data_labels: &[],
    };
    let d = pdp.decide(&c, &r, &Keys::trusting(&[&root()]), &Revs::clean(), NOW);
    assert_eq!(d.verdict, Verdict::Allow);
}

/// A chain of `links` links, each holder key(i), budget `root_rem` at the root and the
/// largest allowed budget after.
fn deep_chain(links: usize, root_rem: u8) -> Vec<SignedCapability> {
    let mut chain = vec![forge_full(
        &root(),
        &kid_of(&key(1)),
        &["tool:*"],
        &DX,
        0,
        FAR,
        1,
        root_rem,
        None,
    )];
    for i in 1..links {
        let holder = key(i as u8);
        let rem = chain[i - 1].capability().remaining().saturating_sub(1);
        let next = kid_of(&key(i as u8 + 1));
        let l = forge_full(
            &holder,
            &next,
            &["tool:*"],
            &DX,
            0,
            FAR,
            1,
            rem,
            Some(&chain[i - 1]),
        );
        chain.push(l);
    }
    chain
}

#[test]
fn budget_bounds_chain_length_below_the_hard_cap() {
    // remaining = 2 at the root allows exactly two delegation steps (three links).
    assert_eq!(verify(&deep_chain(3, 2)).map(|_| ()), Ok(()));
    assert_eq!(err(&deep_chain(4, 2)), E::DepthExhausted);
    assert_eq!(err(&deep_chain(2, 0)), E::DepthExhausted);
}

#[test]
fn hard_cap_still_applies_with_a_large_budget() {
    assert_eq!(
        verify(&deep_chain(MAX_CHAIN_LEN, MAX_REMAINING)).map(|_| ()),
        Ok(())
    );
    assert_eq!(
        err(&deep_chain(MAX_CHAIN_LEN + 1, MAX_REMAINING)),
        E::ChainTooLong
    );
}

#[test]
fn compromised_delegate_cannot_reset_its_budget_or_start() {
    // key(2) holds a link with budget 1 that starts at NOW-10. It re-mints to itself.
    let (a, b) = (key(1), key(2));
    let r = forge_full(
        &root(),
        &kid_of(&a),
        &["tool:*"],
        &DX,
        NOW - 10,
        FAR,
        1,
        2,
        None,
    );
    let m = forge_full(
        &a,
        &kid_of(&b),
        &["tool:*"],
        &DX,
        NOW - 10,
        FAR,
        1,
        1,
        Some(&r),
    );
    let same = forge_full(
        &b,
        &kid_of(&b),
        &["tool:*"],
        &DX,
        NOW - 10,
        FAR,
        1,
        1,
        Some(&m),
    );
    assert_eq!(err(&[r.clone(), m.clone(), same]), E::DepthExtended);
    let more = forge_full(
        &b,
        &kid_of(&b),
        &["tool:*"],
        &DX,
        NOW - 10,
        FAR,
        1,
        200,
        Some(&m),
    );
    assert_eq!(err(&[r.clone(), m.clone(), more]), E::DepthExtended);
    let earlier = forge_full(&b, &kid_of(&b), &["tool:*"], &DX, 0, FAR, 1, 0, Some(&m));
    assert_eq!(err(&[r.clone(), m.clone(), earlier]), E::NotBeforeLowered);
    let ok = forge_full(
        &b,
        &kid_of(&b),
        &["tool:*"],
        &DX,
        NOW - 10,
        FAR,
        1,
        0,
        Some(&m),
    );
    assert_eq!(
        verify(&[r.clone(), m.clone(), ok.clone()]).map(|_| ()),
        Ok(())
    );
    // And the budget-0 link it got cannot go further.
    let next = forge_full(
        &b,
        "agent:z",
        &["tool:a"],
        &X,
        NOW - 10,
        FAR,
        1,
        0,
        Some(&ok),
    );
    assert_eq!(err(&[r, m, ok, next]), E::DepthExhausted);
}

#[test]
fn remaining_is_signed() {
    let c = pair(0, 1, 0, 0);
    let mut v = link_value(&c[1]);
    set_body(&mut v, "remaining", n(200.0));
    let forged = reparse(&v).unwrap();
    assert_eq!(err(&[c[0].clone(), forged]), E::BadSignature);
}

// ---- format v2 and old capabilities ----

#[test]
fn body_carries_both_members_and_v2() {
    let c = pair(7, 3, 9, 1);
    let jcs = String::from_utf8(c[1].body_jcs().to_vec()).unwrap();
    assert!(jcs.contains("\"not_before_ms\":9"), "{jcs}");
    assert!(jcs.contains("\"remaining\":1"), "{jcs}");
    assert!(jcs.contains("\"v\":2"), "{jcs}");
}

/// A genuinely root-signed v1 body (the pre-E16 format, no `not_before_ms`/`remaining`).
fn signed_v1_root() -> Value {
    let body = format!(
        "{{\"epoch\":1,\"expires_at_ms\":{FAR},\"kid\":\"{}\",\"resources\":[\"tool:*\"],\
         \"rights\":[\"delegate\",\"execute\"],\"subject\":\"agent:x\",\"v\":1}}",
        kid_of(&root())
    );
    let v = canon::parse_strict(body.as_bytes()).unwrap();
    let jcs = canon::to_jcs(&v).unwrap();
    let sig = root().sign(Domain::Capability, &jcs);
    Value::Object(vec![
        ("cap".to_string(), v),
        ("sig".to_string(), s(&sig.to_hex())),
    ])
}

#[test]
fn old_v1_capability_is_refused_fail_closed() {
    let link = signed_v1_root();
    assert_eq!(reparse(&link).unwrap_err(), E::BadVersion);
    let chain = canon::to_jcs(&Value::Array(vec![link])).unwrap();
    assert_eq!(
        dos_authority::cap::parse_chain(&chain).unwrap_err(),
        E::BadVersion
    );
}

#[test]
fn v1_body_relabelled_v2_is_refused() {
    // Changing only `v` leaves the body without the two new members.
    let mut link = signed_v1_root();
    set_body(&mut link, "v", n(2.0));
    assert_eq!(reparse(&link).unwrap_err(), E::BadShape);
}

// ---- minting ----

#[test]
fn delegate_refuses_exhausted_parent() {
    let a = key(1);
    let p = issue_root(
        &root(),
        &grant_full(&kid_of(&a), &["tool:*"], &DX, 0, FAR, 1, 0),
    )
    .unwrap();
    let g = grant("agent:x", &["tool:a"], &X, FAR, 1);
    assert_eq!(delegate(&p, &a, &g, NOW).unwrap_err(), E::DepthExhausted);
}

#[test]
fn delegate_refuses_not_yet_valid_parent() {
    let a = key(1);
    let p = issue_root(
        &root(),
        &grant_full(&kid_of(&a), &["tool:*"], &DX, NOW + 1, FAR, 1, 5),
    )
    .unwrap();
    let g = grant("agent:x", &["tool:a"], &X, FAR, 1);
    assert_eq!(delegate(&p, &a, &g, NOW).unwrap_err(), E::NotYetValid);
    assert!(delegate(&p, &a, &g, NOW + 1).is_ok());
}

#[test]
fn delegate_clamps_start_and_budget() {
    let a = key(1);
    let p = issue_root(
        &root(),
        &grant_full(&kid_of(&a), &["tool:*"], &DX, NOW - 5, FAR, 1, 5),
    )
    .unwrap();
    // Asks for an earlier start and a bigger budget: gets the parent's start and 4.
    let c = delegate(
        &p,
        &a,
        &grant_full("agent:x", &["tool:a"], &X, 0, FAR, 1, 200),
        NOW,
    )
    .unwrap();
    assert_eq!(c.capability().not_before_ms(), NOW - 5);
    assert_eq!(c.capability().remaining(), 4);
    // Asks for a later start and a smaller budget: gets exactly that.
    let c2 = delegate(
        &p,
        &a,
        &grant_full("agent:x", &["tool:a"], &X, NOW + 7, FAR, 1, 1),
        NOW,
    )
    .unwrap();
    assert_eq!(c2.capability().not_before_ms(), NOW + 7);
    assert_eq!(c2.capability().remaining(), 1);
    assert_eq!(verify_at(&[p.clone(), c], NOW), Ok(()));
    assert_eq!(
        verify_at(&[p.clone(), c2.clone()], NOW),
        Err(E::NotYetValid)
    );
    assert_eq!(verify_at(&[p, c2], NOW + 7), Ok(()));
}

#[test]
fn delegate_refuses_an_empty_interval() {
    let a = key(1);
    let p = issue_root(&root(), &grant(&kid_of(&a), &["tool:*"], &DX, FAR, 1)).unwrap();
    let g = grant_full("agent:x", &["tool:a"], &X, FAR, FAR, 1, 0);
    assert_eq!(
        delegate(&p, &a, &g, NOW).unwrap_err(),
        E::EmptyAfterAttenuation
    );
}

#[test]
fn new_codes_are_stable() {
    assert_eq!(E::NotYetValid.code(), "not_yet_valid");
    assert_eq!(E::NotBeforeLowered.code(), "not_before_lowered");
    assert_eq!(E::DepthExhausted.code(), "depth_exhausted");
    assert_eq!(E::DepthExtended.code(), "depth_extended");
}
