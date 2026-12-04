//! OWNER-DOMAIN (design/owner-domain.md): a trust anchor carries an owner domain and an
//! owner kind; a chain is valid only if the root's resources are inside the domain and the
//! anchor is a human. Every failure mode of the design is a test here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::{Right, RightSet, SignedCapability, covers, resource_is_valid};
use dos_authority::mint::{delegate, issue_root};
use dos_authority::{
    AuthorityError as E, BuiltinPdp, OwnerKind, Request, TrustAnchor, TrustAnchors, verify_chain,
};
use dos_core::store::StoreError;
use proptest::prelude::*;

/// In-memory anchors: kid -> anchor.
struct Anchors {
    list: Vec<(String, TrustAnchor)>,
    fail: bool,
}

impl Anchors {
    fn one(domain: &[&str], kind: OwnerKind) -> Anchors {
        Anchors {
            list: vec![(
                kid_of(&root()),
                TrustAnchor {
                    key: root().verifying_key().to_bytes(),
                    domain: domain.iter().map(|s| s.to_string()).collect(),
                    kind,
                },
            )],
            fail: false,
        }
    }
    fn human(domain: &[&str]) -> Anchors {
        Anchors::one(domain, OwnerKind::Human)
    }
}

impl TrustAnchors for Anchors {
    fn anchor(&self, kid: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        if self.fail {
            return Err(StoreError::Unavailable);
        }
        Ok(self
            .list
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, a)| a.clone()))
    }
}

fn owned(chain: &[SignedCapability], a: &Anchors) -> Result<dos_authority::ValidChain, E> {
    verify_chain(chain, a, &Revs::clean(), NOW)
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

#[test]
fn chain_inside_domain_verifies() {
    let v = owned(&chain3(), &Anchors::human(&["tool:*"])).unwrap();
    assert_eq!(v.ids().len(), 3);
}

#[test]
fn root_outside_domain_is_refused() {
    // chain3 root is tool:*, the owner only owns file:*.
    let r = owned(&chain3(), &Anchors::human(&["file:*"]));
    assert_eq!(r.unwrap_err(), E::RootOutsideDomain);
}

#[test]
fn root_wider_than_domain_pattern_is_refused() {
    let r = owned(&chain3(), &Anchors::human(&["tool:send*"]));
    assert_eq!(r.unwrap_err(), E::RootOutsideDomain);
}

#[test]
fn one_root_resource_outside_is_enough_to_refuse() {
    let c = issue_root(
        &root(),
        &grant("agent:x", &["tool:a", "secret:b"], &X, FAR, 1),
    )
    .unwrap();
    let r = owned(&[c], &Anchors::human(&["tool:*"]));
    assert_eq!(r.unwrap_err(), E::RootOutsideDomain);
}

#[test]
fn star_root_needs_star_domain() {
    let c = issue_root(&root(), &grant("agent:x", &["*"], &X, FAR, 1)).unwrap();
    assert_eq!(
        owned(std::slice::from_ref(&c), &Anchors::human(&["tool:*"])).unwrap_err(),
        E::RootOutsideDomain
    );
    // The deliberate migration path: an explicit `*` domain.
    assert!(owned(&[c], &Anchors::human(&["*"])).is_ok());
}

#[test]
fn delegated_child_cannot_leave_the_domain() {
    // The minter clamps, so forge a child that names a resource outside the root (and the
    // domain), correctly signed by the holder. It is refused as an amplification, and the
    // owned path adds no way around that.
    let a = key(1);
    let c0 = issue_root(&root(), &grant(&kid_of(&a), &["tool:*"], &DX, FAR, 1)).unwrap();
    let child = forge(&a, "agent:x", &["secret:b"], &X, FAR, 1, Some(&c0));
    let r = owned(&[c0, child], &Anchors::human(&["tool:*"]));
    assert_eq!(r.unwrap_err(), E::ResourcesAmplified);
}

#[test]
fn machine_anchor_is_refused() {
    let r = owned(&chain3(), &Anchors::one(&["*"], OwnerKind::Machine));
    assert_eq!(r.unwrap_err(), E::MachineRoot);
}

#[test]
fn empty_domain_is_refused() {
    let r = owned(&chain3(), &Anchors::human(&[]));
    assert_eq!(r.unwrap_err(), E::EmptyDomain);
}

#[test]
fn malformed_domain_item_is_refused() {
    for bad in ["", "a*b", "**x"] {
        let r = owned(&chain3(), &Anchors::human(&["tool:*", bad]));
        assert_eq!(r.unwrap_err(), E::BadDomain, "item {bad:?}");
    }
}

#[test]
fn oversized_domain_is_refused() {
    let many: Vec<String> = (0..65).map(|i| format!("r{i:03}")).collect();
    let r = owned(&chain3(), &Anchors::human(&refs(&many)));
    assert_eq!(r.unwrap_err(), E::BadDomain);
}

#[test]
fn domain_narrowed_after_issuance_invalidates_the_chain() {
    let chain = chain3();
    assert!(owned(&chain, &Anchors::human(&["tool:*"])).is_ok());
    // Same chain, same signatures, the owner now owns less.
    let r = owned(&chain, &Anchors::human(&["tool:send_email"]));
    assert_eq!(r.unwrap_err(), E::RootOutsideDomain);
}

#[test]
fn unknown_anchor_and_store_error_refuse() {
    let none = Anchors {
        list: vec![],
        fail: false,
    };
    assert_eq!(owned(&chain3(), &none).unwrap_err(), E::UntrustedRoot);
    let mut down = Anchors::human(&["*"]);
    down.fail = true;
    assert_eq!(owned(&chain3(), &down).unwrap_err(), E::StoreUnavailable);
}

#[test]
fn bad_anchor_key_is_untrusted() {
    let mut a = Anchors::human(&["*"]);
    a.list[0].1.key = [0u8; 32];
    assert_eq!(owned(&chain3(), &a).unwrap_err(), E::UntrustedRoot);
}

#[test]
fn wrong_root_key_is_not_masked_by_the_domain() {
    // A key that does not match the root kid is refused by the same check as in
    // verify_chain (kid_mismatch), before any domain logic runs.
    let mut a = Anchors::human(&["*"]);
    a.list[0].1.key = key(9).verifying_key().to_bytes();
    assert_eq!(owned(&chain3(), &a).unwrap_err(), E::KidMismatch);
}

#[test]
fn no_unscoped_path_remains() {
    // E15 (decided 2026-12-02): the former unscoped `verify_chain` is gone. The same
    // trusted key verifies only as a human anchor whose domain covers the root; the
    // "everything" owner must be written as an explicit `*` domain.
    let chain = chain3();
    let star = Keys::trusting(&[&root()]);
    assert!(verify_chain(&chain, &star, &Revs::clean(), NOW).is_ok());
    let narrow = Keys::trusting(&[&root()]).owned_by(OwnerKind::Human, &["file:*"]);
    assert_eq!(
        verify_chain(&chain, &narrow, &Revs::clean(), NOW).unwrap_err(),
        E::RootOutsideDomain
    );
    let machine = Keys::trusting(&[&root()]).owned_by(OwnerKind::Machine, &["*"]);
    assert_eq!(
        verify_chain(&chain, &machine, &Revs::clean(), NOW).unwrap_err(),
        E::MachineRoot
    );
    let empty = Keys::trusting(&[&root()]).owned_by(OwnerKind::Human, &[]);
    assert_eq!(
        verify_chain(&chain, &empty, &Revs::clean(), NOW).unwrap_err(),
        E::EmptyDomain
    );
}

#[test]
fn pdp_decide_denies_outside_and_allows_inside() {
    let chain = chain3();
    let req = Request {
        actor: "agent:x",
        resource: "tool:send_email",
        rights: RightSet::of(&[Right::Execute]),
        tool: Some("send_email"),
        purpose: None,
        data_labels: &[],
    };
    let pdp = BuiltinPdp::new(Vec::new(), true);
    let revs = Revs::clean();
    let ok = pdp.decide(&chain, &req, &Anchors::human(&["tool:*"]), &revs, NOW);
    assert_eq!(ok.reason, "granted");
    let no = pdp.decide(&chain, &req, &Anchors::human(&["file:*"]), &revs, NOW);
    assert_eq!(no.reason, E::RootOutsideDomain.code());
    let machine = pdp.decide(
        &chain,
        &req,
        &Anchors::one(&["*"], OwnerKind::Machine),
        &revs,
        NOW,
    );
    assert_eq!(machine.reason, E::MachineRoot.code());
}

// ---- properties ----

fn dres() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*".to_string()),
        Just("tool:*".to_string()),
        Just("tool:a*".to_string()),
        Just("tool:a".to_string()),
        Just("tool:ab".to_string()),
        Just("file:*".to_string()),
        Just("file:x".to_string()),
    ]
}

fn dres_vec() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(dres(), 1..4)
}

fn within(items: &[String], domain: &[String]) -> bool {
    items.iter().all(|c| domain.iter().any(|d| covers(d, c)))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    /// For any valid owned chain, every capability's resources are inside the domain; and
    /// the chain verifies exactly when its root is inside the domain.
    #[test]
    fn valid_owned_chain_stays_inside_domain(
        domain in dres_vec(),
        root_res in dres_vec(),
        mid_res in dres_vec(),
        leaf_res in dres_vec(),
    ) {
        prop_assume!(domain.iter().all(|d| resource_is_valid(d)));
        let a = key(1);
        let b = key(2);
        let Ok(c0) = issue_root(&root(), &grant(&kid_of(&a), &refs(&root_res), &DX, FAR, 1)) else { return Ok(()); };
        let Ok(c1) = delegate(&c0, &a, &grant(&kid_of(&b), &refs(&mid_res), &DX, FAR, 1), NOW) else { return Ok(()); };
        let Ok(c2) = delegate(&c1, &b, &grant("agent:x", &refs(&leaf_res), &X, FAR, 1), NOW) else { return Ok(()); };
        let chain = vec![c0, c1, c2];
        let res = owned(&chain, &Anchors::human(&refs(&domain)));
        prop_assert_eq!(res.is_ok(), within(chain[0].capability().resources(), &domain));
        if res.is_ok() {
            for l in &chain {
                prop_assert!(within(l.capability().resources(), &domain));
            }
        } else {
            prop_assert_eq!(res.unwrap_err(), E::RootOutsideDomain);
        }
    }

    /// Since E15 there is no unscoped verifier to compare with: a chain verified under any
    /// domain verifies under the explicit `*` domain (the widest one), the `*` human anchor
    /// verifies every well formed root, and a machine anchor never verifies whatever the
    /// domain.
    #[test]
    fn owned_implies_star_domain_and_machine_never(domain in dres_vec(), root_res in dres_vec()) {
        let Ok(c) = issue_root(&root(), &grant("agent:x", &refs(&root_res), &X, FAR, 1)) else { return Ok(()); };
        let chain = [c];
        if owned(&chain, &Anchors::human(&refs(&domain))).is_ok() {
            prop_assert!(verify_chain(&chain, &Keys::trusting(&[&root()]), &Revs::clean(), NOW).is_ok());
        }
        prop_assert!(owned(&chain, &Anchors::human(&["*"])).is_ok());
        prop_assert!(owned(&chain, &Anchors::one(&refs(&domain), OwnerKind::Machine)).is_err());
    }
}
