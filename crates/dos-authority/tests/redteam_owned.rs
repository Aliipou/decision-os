//! E15 red team: attacks on the owned-only `verify_chain` (decided 2026-12-02). Every
//! chain verification now requires a human trust anchor whose domain covers every root
//! resource. Each attack below is a permanent test; the two guards (human anchor, domain
//! coverage) are each mutation-checked against these tests (status/e15-owned.md).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{delegate, issue_root};
use dos_authority::{
    AuthorityError as E, BuiltinPdp, OwnerKind, Request, TrustAnchor, TrustAnchors, verify_chain,
};
use dos_core::sign::SigningKey;
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;

/// Anchors with a kind and domain per key.
struct PerKid(Vec<(String, TrustAnchor)>);

impl PerKid {
    fn new(list: &[(&SigningKey, OwnerKind, &[&str])]) -> PerKid {
        PerKid(
            list.iter()
                .map(|(k, kind, dom)| {
                    (
                        kid_of(k),
                        TrustAnchor {
                            key: k.verifying_key().to_bytes(),
                            domain: dom.iter().map(|s| s.to_string()).collect(),
                            kind: *kind,
                        },
                    )
                })
                .collect(),
        )
    }
}

impl TrustAnchors for PerKid {
    fn anchor(&self, kid: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        Ok(self
            .0
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, a)| a.clone()))
    }
}

fn human(domain: &[&str]) -> Keys {
    Keys::trusting(&[&root()]).owned_by(OwnerKind::Human, domain)
}

fn send_email(actor: &str) -> Request<'_> {
    Request {
        actor,
        resource: "tool:send_email",
        rights: RightSet::of(&X),
        tool: Some("send_email"),
        purpose: None,
        data_labels: &[],
    }
}

#[test]
fn machine_anchor_with_star_domain_cannot_root_a_chain() {
    // A machine key registered as a trusted anchor with the widest domain.
    let k = Keys::trusting(&[&root()]).owned_by(OwnerKind::Machine, &["*"]);
    assert_eq!(
        verify_chain(&chain3(), &k, &Revs::clean(), NOW).unwrap_err(),
        E::MachineRoot
    );
}

#[test]
fn machine_anchor_is_refused_by_the_pdp() {
    let k = Keys::trusting(&[&root()]).owned_by(OwnerKind::Machine, &["*"]);
    let d =
        BuiltinPdp::default().decide(&chain3(), &send_email("agent:x"), &k, &Revs::clean(), NOW);
    assert_eq!(
        (d.verdict, d.reason, d.leaf),
        (Verdict::Deny, "machine_root", None)
    );
}

#[test]
fn pdp_refuses_root_outside_domain_even_when_the_leaf_is_inside() {
    // chain3's leaf is tool:send_email (inside), but its root is tool:* (wider than the
    // domain). Coverage is checked on the root, not only on the requested resource.
    let k = human(&["tool:send_email"]);
    let d =
        BuiltinPdp::default().decide(&chain3(), &send_email("agent:x"), &k, &Revs::clean(), NOW);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Deny, "root_outside_domain")
    );
    // Control: the owner of tool:* grants it.
    let d = BuiltinPdp::default().decide(
        &chain3(),
        &send_email("agent:x"),
        &human(&["tool:*"]),
        &Revs::clean(),
        NOW,
    );
    assert_eq!((d.verdict, d.reason), (Verdict::Allow, "granted"));
}

#[test]
fn wildcard_root_under_a_narrow_owner_refused() {
    let c = issue_root(&root(), &grant("agent:x", &["*"], &X, FAR, 1)).unwrap();
    assert_eq!(
        verify_chain(&[c], &human(&["tool:*"]), &Revs::clean(), NOW).unwrap_err(),
        E::RootOutsideDomain
    );
}

#[test]
fn pattern_root_over_an_exact_domain_item_refused() {
    // "tool:send_email*" also covers tool:send_email_all; the owner owns only the exact name.
    let c = issue_root(
        &root(),
        &grant("agent:x", &["tool:send_email*"], &X, FAR, 1),
    )
    .unwrap();
    assert_eq!(
        verify_chain(&[c], &human(&["tool:send_email"]), &Revs::clean(), NOW).unwrap_err(),
        E::RootOutsideDomain
    );
}

#[test]
fn sibling_prefix_is_not_inside_the_domain() {
    // Domain "tool:*" does not cover "toolbox:x" nor "tool" (no colon).
    for res in ["toolbox:x", "tool"] {
        let c = issue_root(&root(), &grant("agent:x", &[res], &X, FAR, 1)).unwrap();
        assert_eq!(
            verify_chain(&[c], &human(&["tool:*"]), &Revs::clean(), NOW).unwrap_err(),
            E::RootOutsideDomain,
            "root resource {res:?}"
        );
    }
}

#[test]
fn star_owner_intermediate_does_not_lend_its_domain_to_the_root() {
    // The root anchor owns only file:*; an intermediate delegator is itself a human anchor
    // owning everything. Only the root's anchor counts: refused.
    let anchors = PerKid::new(&[
        (&root(), OwnerKind::Human, &["file:*"]),
        (&key(1), OwnerKind::Human, &["*"]),
        (&key(2), OwnerKind::Human, &["*"]),
    ]);
    assert_eq!(
        verify_chain(&chain3(), &anchors, &Revs::clean(), NOW).unwrap_err(),
        E::RootOutsideDomain
    );
}

#[test]
fn re_rooting_at_a_star_owned_delegate_refused() {
    // key(1) is a human anchor owning everything; it tries to present its delegated link
    // (or a fresh self-signed root) as the root of the chain.
    let anchors = PerKid::new(&[
        (&root(), OwnerKind::Human, &["file:*"]),
        (&key(1), OwnerKind::Human, &["*"]),
    ]);
    let c = chain3();
    assert_eq!(
        verify_chain(&c[1..], &anchors, &Revs::clean(), NOW).unwrap_err(),
        E::RootNotAnchored
    );
    // A fresh root by key(1) inside its own domain is legitimately its own authority,
    // and it is limited to what key(1)'s owner owns.
    let own = issue_root(&key(1), &grant("agent:x", &["tool:send_email"], &X, FAR, 1)).unwrap();
    assert!(verify_chain(&[own], &anchors, &Revs::clean(), NOW).is_ok());
}

#[test]
fn root_with_one_owned_and_one_foreign_resource_refused() {
    let a = key(1);
    let c0 = issue_root(
        &root(),
        &grant(&kid_of(&a), &["tool:send_email", "secret:db"], &DX, FAR, 1),
    )
    .unwrap();
    // The delegate narrows to the owned resource only; the root is still outside.
    let c1 = delegate(
        &c0,
        &a,
        &grant("agent:x", &["tool:send_email"], &X, FAR, 1),
        NOW,
    )
    .unwrap();
    let chain: Vec<SignedCapability> = vec![c0, c1];
    assert_eq!(
        verify_chain(&chain, &human(&["tool:*"]), &Revs::clean(), NOW).unwrap_err(),
        E::RootOutsideDomain
    );
}

#[test]
fn domain_check_runs_after_the_signature_check() {
    // A forged root (wrong key) under an anchor that would otherwise refuse on domain:
    // the signature failure is reported first, so a domain error never leaks whether a
    // forged root would have been in scope.
    let forged = forge(&key(66), "agent:x", &["tool:*"], &Right::ALL, FAR, 1, None);
    let mut k = human(&["file:*"]);
    k.raw
        .push((kid_of(&key(66)), root().verifying_key().to_bytes()));
    assert_eq!(
        verify_chain(&[forged], &k, &Revs::clean(), NOW).unwrap_err(),
        E::KidMismatch
    );
}

#[test]
fn anchor_store_failure_refuses_before_domain() {
    let mut k = human(&["*"]);
    k.fail = true;
    assert_eq!(
        verify_chain(&chain3(), &k, &Revs::clean(), NOW).unwrap_err(),
        E::StoreUnavailable
    );
}
