//! Workstream D (design/nosuper.md): no superuser over an owner's objects or consent, and
//! attested provenance of decision inputs.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::*;
use dos_authority::attest::{
    AttestError, FactAuthorities, FactKind, Gate, Input, PersonKeys, attestation_bytes, gate,
    verify_attestation,
};
use dos_authority::mint::{delegate, issue_root};
use dos_authority::pdp::{BuiltinPdp, Request};
use dos_authority::sovereign::{
    Ownership, PrivilegedKeys, Role, SovereigntyError, decide_sovereign, verify_chain_sovereign,
};
use dos_authority::{OwnerKind, TrustAnchor, TrustAnchors};
use dos_core::sign::{Domain, SigningKey};
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;
use proptest::prelude::*;

/// The owner (root()) owns `files:alice/*`; the operator (key 50) registered itself as a
/// human anchor with domain `*` (the overlap verify_chain_owned alone cannot see).
struct Anchors;
impl TrustAnchors for Anchors {
    fn anchor(&self, kid: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        let mk = |k: &SigningKey, d: &str| TrustAnchor {
            key: k.verifying_key().to_bytes(),
            domain: vec![d.to_string()],
            kind: OwnerKind::Human,
        };
        Ok(if kid == kid_of(&root()) {
            Some(mk(&root(), "files:alice/*"))
        } else if kid == kid_of(&operator()) {
            Some(mk(&operator(), "*"))
        } else {
            None
        })
    }
}

fn operator() -> SigningKey {
    key(50)
}

struct Owners;
impl Ownership for Owners {
    fn owner_of(&self, r: &str, _now: i64) -> Result<Option<String>, StoreError> {
        Ok(if r.starts_with("files:alice/") {
            Some(kid_of(&root()))
        } else if r.starts_with("ops:") {
            Some(kid_of(&operator()))
        } else {
            None
        })
    }
}

struct Infra;
impl PrivilegedKeys for Infra {
    fn role(&self, kid: &str) -> Result<Option<Role>, StoreError> {
        Ok((kid == kid_of(&operator())).then_some(Role::Operator))
    }
}

struct Failing;
impl Ownership for Failing {
    fn owner_of(&self, _r: &str, _now: i64) -> Result<Option<String>, StoreError> {
        Err(StoreError::Unavailable)
    }
}

fn sov(
    chain: &[dos_authority::SignedCapability],
    r: &str,
) -> Result<dos_authority::ValidChain, SovereigntyError> {
    verify_chain_sovereign(chain, &Anchors, &Revs::clean(), &Owners, &Infra, r, NOW)
}

#[test]
fn operator_root_over_an_owners_object_is_refused() {
    let c = issue_root(
        &operator(),
        &grant("agent:x", &["files:alice/*"], &X, FAR, 1),
    )
    .unwrap();
    // The owner-domain check alone accepts it (domain `*`): the gap this closes.
    assert!(
        dos_authority::verify_chain_owned(std::slice::from_ref(&c), &Anchors, &Revs::clean(), NOW)
            .is_ok()
    );
    assert_eq!(
        sov(&[c], "files:alice/diary.txt").err(),
        Some(SovereigntyError::PrivilegedOverride(Role::Operator))
    );
}

#[test]
fn owner_root_is_accepted_and_operator_may_act_only_as_owners_delegate() {
    let c0 = issue_root(
        &root(),
        &grant(&kid_of(&operator()), &["files:alice/*"], &DX, FAR, 1),
    )
    .unwrap();
    let c1 = delegate(
        &c0,
        &operator(),
        &grant("agent:x", &["files:alice/backup"], &X, FAR, 1),
        NOW,
    )
    .unwrap();
    assert!(sov(&[c0.clone(), c1.clone()], "files:alice/backup").is_ok());
    // ... and only within what the owner granted.
    assert_eq!(
        sov(&[c0, c1], "files:alice/diary.txt").err(),
        Some(SovereigntyError::ResourceNotCovered)
    );
}

#[test]
fn operator_owns_its_own_objects_only() {
    let c = issue_root(&operator(), &grant("agent:x", &["ops:logs"], &X, FAR, 1)).unwrap();
    assert!(sov(&[c], "ops:logs").is_ok());
}

#[test]
fn unknown_owner_defers_and_store_error_refuses() {
    let c = issue_root(&operator(), &grant("agent:x", &["misc:thing"], &X, FAR, 1)).unwrap();
    let e = sov(std::slice::from_ref(&c), "misc:thing").err().unwrap();
    assert_eq!(e, SovereigntyError::OwnerUnknown);
    assert_eq!(e.verdict(), Verdict::Defer);
    let r = verify_chain_sovereign(
        &[c],
        &Anchors,
        &Revs::clean(),
        &Failing,
        &Infra,
        "misc:thing",
        NOW,
    );
    assert_eq!(r.err(), Some(SovereigntyError::StoreUnavailable));
}

#[test]
fn pdp_with_sovereignty_never_allows_an_operator_override() {
    let pdp = BuiltinPdp::new(Vec::new(), false);
    let c = issue_root(
        &operator(),
        &grant("agent:x", &["files:alice/*"], &X, FAR, 1),
    )
    .unwrap();
    let req = Request {
        actor: "agent:x",
        resource: "files:alice/diary.txt",
        rights: rights(&X),
        tool: None,
        purpose: None,
        data_labels: &[],
    };
    // The plain owned PDP allows it; the sovereign one denies it.
    assert_eq!(
        pdp.decide_owned(
            std::slice::from_ref(&c),
            &req,
            &Anchors,
            &Revs::clean(),
            NOW
        )
        .verdict,
        Verdict::Allow
    );
    assert_eq!(
        decide_sovereign(
            &pdp,
            &[c],
            &req,
            &Anchors,
            &Revs::clean(),
            &Owners,
            &Infra,
            NOW
        ),
        (Verdict::Deny, "privileged_override")
    );
}

// ---- attestations ----

const ALICE: u8 = 61;
const REGISTRY: u8 = 62;

struct Reg;
impl FactAuthorities for Reg {
    fn authorities(&self, k: FactKind, _now: i64) -> Result<Vec<[u8; 32]>, StoreError> {
        Ok(match k {
            FactKind::ConsentGiven => Vec::new(),
            // The operator key is (mis)listed as an authority: still refused.
            _ => vec![
                key(REGISTRY).verifying_key().to_bytes(),
                operator().verifying_key().to_bytes(),
            ],
        })
    }
}
struct People;
impl PersonKeys for People {
    fn person_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == kid_of(&key(ALICE))).then(|| key(ALICE).verifying_key().to_bytes()))
    }
}

fn signed(
    signer: &SigningKey,
    kind: FactKind,
    person: &str,
    value: bool,
    from: i64,
    to: i64,
) -> (Vec<u8>, String) {
    let b = attestation_bytes(
        kind,
        person,
        "files:alice/diary.txt",
        value,
        from,
        to,
        &kid_of(signer),
    )
    .unwrap();
    let s = signer.sign(Domain::Consent, &b).to_hex();
    (b, s)
}

fn check(b: &[u8], s: &str) -> Result<dos_authority::attest::Attested, AttestError> {
    verify_attestation(b, s, &Reg, &People, &Infra, NOW)
}

#[test]
fn consent_only_from_the_person_never_from_the_operator() {
    let alice = kid_of(&key(ALICE));
    let (b, s) = signed(&key(ALICE), FactKind::ConsentGiven, &alice, true, 0, FAR);
    let a = check(&b, &s).unwrap();
    assert_eq!(
        (a.kind(), a.value(), a.person()),
        (FactKind::ConsentGiven, true, alice.as_str())
    );
    // The operator signs "alice consented": refused as an infrastructure issuer.
    let (b, s) = signed(&operator(), FactKind::ConsentGiven, &alice, true, 0, FAR);
    assert_eq!(check(&b, &s), Err(AttestError::PrivilegedIssuer));
    // The registry signs it: not the person.
    let (b, s) = signed(&key(REGISTRY), FactKind::ConsentGiven, &alice, true, 0, FAR);
    assert_eq!(check(&b, &s), Err(AttestError::NotAuthoritative));
}

#[test]
fn ownership_only_from_the_registry_never_from_the_operator() {
    let alice = kid_of(&key(ALICE));
    let (b, s) = signed(&key(REGISTRY), FactKind::IsOwner, &alice, true, 0, FAR);
    assert!(check(&b, &s).is_ok());
    let (b, s) = signed(
        &operator(),
        FactKind::IsOwner,
        &kid_of(&operator()),
        true,
        0,
        FAR,
    );
    assert_eq!(check(&b, &s), Err(AttestError::PrivilegedIssuer));
    let (b, s) = signed(&key(99), FactKind::IsThirdParty, &alice, false, 0, FAR);
    assert_eq!(check(&b, &s), Err(AttestError::NotAuthoritative));
}

#[test]
fn attestation_is_strict() {
    let alice = kid_of(&key(ALICE));
    let (b, s) = signed(&key(REGISTRY), FactKind::IsOwner, &alice, true, 0, FAR);
    // Signature in another domain.
    let other = key(REGISTRY).sign(Domain::Decision, &b).to_hex();
    assert_eq!(check(&b, &other), Err(AttestError::BadSignature));
    // A flipped value under the old signature.
    let flipped = String::from_utf8(b.clone())
        .unwrap()
        .replace("\"value\":true", "\"value\":false");
    assert_eq!(
        check(flipped.as_bytes(), &s),
        Err(AttestError::BadSignature)
    );
    // An extra member.
    let extra = String::from_utf8(b.clone())
        .unwrap()
        .replacen('{', "{\"admin\":true,", 1);
    assert_eq!(check(extra.as_bytes(), &s), Err(AttestError::Malformed));
    // Time window.
    let (b2, s2) = signed(
        &key(REGISTRY),
        FactKind::IsOwner,
        &alice,
        true,
        NOW + 1,
        FAR,
    );
    assert_eq!(check(&b2, &s2), Err(AttestError::NotYetValid));
    let (b3, s3) = signed(&key(REGISTRY), FactKind::IsOwner, &alice, true, 0, NOW);
    assert_eq!(check(&b3, &s3), Err(AttestError::Expired));
    assert!(check(&b, &s).is_ok());
}

#[test]
fn model_asserted_or_unattested_facts_defer() {
    let alice = kid_of(&key(ALICE));
    let (b, s) = signed(&key(REGISTRY), FactKind::IsOwner, &alice, true, 0, FAR);
    let a = check(&b, &s).unwrap();
    assert!(matches!(gate(&[Input::Attested(&a)]), Gate::Facts(f) if f.len() == 1));
    for v in [true, false] {
        let g = gate(&[
            Input::Attested(&a),
            Input::ModelAsserted {
                kind: FactKind::ConsentGiven,
                value: v,
            },
        ]);
        assert_eq!(g.verdict(), Some(Verdict::Defer));
        let g = gate(&[Input::Unattested {
            kind: FactKind::IsThirdParty,
            value: v,
        }]);
        assert_eq!(
            g,
            Gate::Defer {
                kind: FactKind::IsThirdParty,
                code: "fact_unattested"
            }
        );
    }
}

proptest! {
    /// J6-03 fuzz: no value a model asserts, in any position, ever changes the gate's
    /// answer: with any non-attested input it is DEFER, and its value is never read.
    #[test]
    fn model_values_never_flip_the_gate(vals in prop::collection::vec(any::<bool>(), 1..8), pos in 0usize..8) {
        let alice = kid_of(&key(ALICE));
        let (b, s) = signed(&key(REGISTRY), FactKind::IsOwner, &alice, true, 0, FAR);
        let a = check(&b, &s).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let mk = |flip: bool| {
            let mut v: Vec<Input<'_>> = vals.iter().map(|_| Input::Attested(&a)).collect();
            let p = pos % v.len();
            v[p] = Input::ModelAsserted { kind: FactKind::ConsentGiven, value: vals[p] ^ flip };
            gate(&v)
        };
        prop_assert_eq!(mk(false), mk(true));
        prop_assert_eq!(mk(false).verdict(), Some(Verdict::Defer));
    }
}
