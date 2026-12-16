//! Registry rules, one test per rule of `design/registry.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::Right;
use dos_authority::{BuiltinPdp, RightSet};
use dos_core::verdict::Verdict;
use dos_registry::record::{Kind, body_value, l, n, s, sign};
use dos_registry::{Access, Reason, Record, Reject, Title, chain_verdict};

fn v(w: &W, o: &str, who: u8, a: Access) -> (Verdict, Reason) {
    let d = w.reg.decide(o, &kid(who), a, w.now);
    (d.verdict, d.reason)
}

// ---------------------------------------------------------------- persons

#[test]
fn registering_a_person_needs_the_key_and_an_attestor_quorum() {
    let mut w = W::new();
    let body = |i: u8| {
        body_value(
            Kind::RegisterPerson,
            REG,
            0,
            vec![
                ("person", s(&kid(i))),
                ("key", s(&pk(i).verifying_key().to_hex())),
            ],
        )
        .unwrap()
    };
    // one attestor is not a quorum
    let r = sign(&body(1), &[&pk(1), &ak(1)]).unwrap();
    assert_eq!(w.apply(&r), Err(Reject::AttestorQuorum));
    // attestors without the person's own key
    let r = sign(&body(1), &[&ak(1), &ak(2)]).unwrap();
    assert_eq!(w.apply(&r), Err(Reject::MissingSignature));
    // a kid that is not the key's
    let bad = body_value(
        Kind::RegisterPerson,
        REG,
        0,
        vec![
            ("person", s(&kid(2))),
            ("key", s(&pk(1).verifying_key().to_hex())),
        ],
    )
    .unwrap();
    assert_eq!(
        w.apply(&sign(&bad, &[&pk(1), &ak(1), &ak(2)]).unwrap()),
        Err(Reject::BadValue)
    );
    w.register(1).unwrap();
    assert_eq!(w.register(1), Err(Reject::AlreadyRegistered));
    // an attestor key can never become a party
    let r = sign(
        &body_value(
            Kind::RegisterPerson,
            REG,
            0,
            vec![
                ("person", s(&ak(3).kid().to_hex())),
                ("key", s(&ak(3).verifying_key().to_hex())),
            ],
        )
        .unwrap(),
        &[&ak(3), &ak(1), &ak(2)],
    )
    .unwrap();
    assert_eq!(w.apply(&r), Err(Reject::AlreadyRegistered));
}

#[test]
fn records_for_another_registry_or_back_in_time_are_refused() {
    let mut w = W::with(2);
    let r = sign(
        &body_value(
            Kind::Challenge,
            "other-registry",
            0,
            vec![
                ("object", s("f")),
                ("challenger", s(&kid(1))),
                ("grounds", s(&"ef".repeat(32))),
            ],
        )
        .unwrap(),
        &[&pk(1)],
    )
    .unwrap();
    assert_eq!(w.apply(&r), Err(Reject::WrongRegistry));
    w.acquire("f", 1, 2).unwrap();
    w.at(T0 - 1);
    assert_eq!(w.challenge("f", 2), Err(Reject::TimeWentBack));
}

// ---------------------------------------------------------------- no default owner

#[test]
fn no_record_means_defer_with_nobody_to_route_to() {
    let w = W::with(1);
    let d = w
        .reg
        .decide("file:/nobody", &kid(1), Access::Exclusive, w.now);
    assert_eq!((d.verdict, d.reason), (Verdict::Defer, Reason::NoOwner));
    assert!(d.route_to.is_empty());
    assert_eq!(v(&w, "file:/nobody", 1, Access::Use).0, Verdict::Defer);
}

#[test]
fn bad_queries_and_unknown_principals_are_deny() {
    let w = W::with(1);
    assert_eq!(
        v(&w, "a*", 1, Access::Use),
        (Verdict::Deny, Reason::BadQuery)
    );
    let d = w.reg.decide("f", "operator", Access::Use, w.now);
    assert_eq!(d.verdict, Verdict::Deny);
    let d = w
        .reg
        .decide("f", &operator().kid().to_hex(), Access::Use, w.now);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Deny, Reason::PrincipalUnknown)
    );
}

// ---------------------------------------------------------------- acquisition

#[test]
fn first_registration_waits_out_the_window_and_a_rival_makes_it_disputed() {
    let mut w = W::with(3);
    w.acquire("land:1", 1, 2).unwrap();
    assert_eq!(
        v(&w, "land:1", 1, Access::Exclusive),
        (Verdict::Defer, Reason::ChallengeWindow)
    );
    w.at(T0 + WINDOW);
    assert_eq!(
        v(&w, "land:1", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    // A later registration races nothing: it opens a dispute, it never overwrites.
    w.acquire("land:1", 3, 2).unwrap();
    let d = w.reg.decide("land:1", &kid(1), Access::Exclusive, w.now);
    assert_eq!((d.verdict, d.reason), (Verdict::Defer, Reason::Disputed));
    let mut want = vec![kid(1), kid(3)];
    want.sort();
    assert_eq!(d.route_to, want);
    assert_eq!(v(&w, "land:1", 3, Access::Exclusive).0, Verdict::Defer);
    assert_eq!(v(&w, "land:1", 3, Access::Use).0, Verdict::Defer);
    assert_eq!(d.provenance.len(), 2);
}

#[test]
fn acquisition_needs_an_independent_living_witness_and_a_known_basis() {
    let mut w = W::with(2);
    // self-witnessing
    assert_eq!(w.acquire("x", 1, 1), Err(Reject::BadValue));
    // unregistered witness
    let r = rec(
        Kind::Acquire,
        0,
        vec![
            ("object", s("x")),
            ("claimant", s(&kid(1))),
            ("basis", s("first_possession")),
            ("evidence", s(&"ab".repeat(32))),
            ("witnesses", l(&[kid(9)])),
        ],
        &[&pk(1), &pk(9)],
    );
    assert_eq!(w.apply(&r), Err(Reject::UnknownSigner));
    // registration by decree is not an acquisition basis
    let r = rec(
        Kind::Acquire,
        0,
        vec![
            ("object", s("x")),
            ("claimant", s(&kid(1))),
            ("basis", s("decree")),
            ("evidence", s(&"ab".repeat(32))),
            ("witnesses", l(&[kid(2)])),
        ],
        &[&pk(1), &pk(2)],
    );
    assert_eq!(w.apply(&r), Err(Reject::NotEvidence));
    // the witness did not sign
    let r = rec(
        Kind::Acquire,
        0,
        vec![
            ("object", s("x")),
            ("claimant", s(&kid(1))),
            ("basis", s("improvement")),
            ("evidence", s(&"ab".repeat(32))),
            ("witnesses", l(&[kid(2)])),
        ],
        &[&pk(1)],
    );
    assert_eq!(w.apply(&r), Err(Reject::MissingSignature));
    assert!(w.reg.object("x").is_none());
}

// ---------------------------------------------------------------- operator never changes title

#[test]
fn no_operator_admin_or_attestor_path_changes_title() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    let before = w.reg.clone();
    // 1. a decree, an assignment, a vote: not evidence
    for tag in [
        "admin_decree",
        "operator_assign",
        "majority_vote",
        "register_owner",
        "genesis",
    ] {
        let body = dos_core::canon::Value::Object(vec![
            ("t".into(), s(&format!("dos-registry/v1/{tag}"))),
            ("registry".into(), s(REG)),
            ("version".into(), n(w.nonce("f"))),
            ("object".into(), s("f")),
            ("owner".into(), s(&kid(3))),
        ]);
        let r = Record::from_value(&dos_core::canon::Value::Object(vec![
            ("body".into(), body),
            ("sigs".into(), dos_core::canon::Value::Array(vec![])),
        ]));
        assert!(
            matches!(r, Err(Reject::NotEvidence) | Err(Reject::BadShape)),
            "{tag}: {r:?}"
        );
    }
    // 2. a transfer signed by the operator key: unknown signer
    let to = [kid(3)];
    assert_eq!(
        w.transfer("f", &to, &[&operator(), &pk(3)]),
        Err(Reject::UnknownSigner)
    );
    // 3. a transfer signed by every attestor (and the recipient): still not the owner's
    assert_eq!(
        w.transfer("f", &to, &[&ak(1), &ak(2), &ak(3), &pk(3)]),
        Err(Reject::MissingSignature)
    );
    // 4. an "adjudication" of an undisputed living title: immune
    w.appoint("f", 1, 2).unwrap();
    let before_appoint = w.reg.clone();
    assert_eq!(w.adjudicate("f", 2, &to), Err(Reject::NotDisputedOrEstate));
    assert_eq!(w.reg, before_appoint);
    // 5. a death attestation by one attestor is no quorum
    let r = rec(
        Kind::AttestDeath,
        w.pver(1),
        vec![("person", s(&kid(1)))],
        &[&ak(1)],
    );
    assert_eq!(w.apply(&r), Err(Reject::AttestorQuorum));
    // title is exactly what it was
    assert_eq!(
        w.reg.object("f").unwrap().title,
        before.object("f").unwrap().title
    );
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
}

// ---------------------------------------------------------------- transfer

#[test]
fn transfer_needs_every_root_and_the_recipient_and_cannot_be_replayed() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    let to = [kid(2)];
    // recipient did not accept
    assert_eq!(
        w.transfer("f", &to, &[&pk(1)]),
        Err(Reject::MissingSignature)
    );
    // owner did not sign
    assert_eq!(
        w.transfer("f", &to, &[&pk(2)]),
        Err(Reject::MissingSignature)
    );
    let r = rec(
        Kind::Transfer,
        w.nonce("f"),
        vec![
            ("object", s("f")),
            ("to", l(&to)),
            ("kind", s("sale")),
            ("terms", s(&"cd".repeat(32))),
        ],
        &[&pk(1), &pk(2)],
    );
    w.apply(&r).unwrap();
    assert_eq!(
        v(&w, "f", 2, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    let d = w.reg.decide("f", &kid(1), Access::Exclusive, w.now);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Defer, Reason::OwnerConsentRequired)
    );
    assert_eq!(d.route_to, vec![kid(2)]);
    // give it back, then replay the first sale: stale version
    w.transfer("f", &[kid(1)], &[&pk(1), &pk(2)]).unwrap();
    assert_eq!(w.apply(&r), Err(Reject::StaleVersion));
    // unknown transfer kind
    let r = rec(
        Kind::Transfer,
        w.nonce("f"),
        vec![
            ("object", s("f")),
            ("to", l(&to)),
            ("kind", s("confiscation")),
            ("terms", s(&"cd".repeat(32))),
        ],
        &[&pk(1), &pk(2)],
    );
    assert_eq!(w.apply(&r), Err(Reject::NotEvidence));
}

#[test]
fn a_fresh_claim_cannot_be_laundered_by_transfer_inside_its_window() {
    let mut w = W::with(3);
    w.acquire("f", 1, 2).unwrap();
    assert_eq!(
        w.transfer("f", &[kid(3)], &[&pk(1), &pk(3)]),
        Err(Reject::ChallengeWindow)
    );
}

// ---------------------------------------------------------------- dispute

#[test]
fn a_challenge_freezes_the_title_for_everyone_until_an_appointed_arbiter_decides() {
    let mut w = W::with(4);
    w.own("f", 1, 2);
    // vague grounds are no claim
    let r = rec(
        Kind::Challenge,
        w.nonce("f"),
        vec![
            ("object", s("f")),
            ("challenger", s(&kid(3))),
            ("grounds", s(&"0".repeat(64))),
        ],
        &[&pk(3)],
    );
    assert_eq!(w.apply(&r), Err(Reject::BadValue));
    w.challenge("f", 3).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Defer, Reason::Disputed)
    );
    assert_eq!(
        v(&w, "f", 1, Access::Use),
        (Verdict::Defer, Reason::Disputed)
    );
    // the owner cannot sell out of a dispute
    assert_eq!(
        w.transfer("f", &[kid(2)], &[&pk(1), &pk(2)]),
        Err(Reject::Disputed)
    );
    // arbiter 4, appointed only by the owner: refused
    w.appoint("f", 1, 4).unwrap();
    assert_eq!(
        w.adjudicate("f", 4, &[kid(3)]),
        Err(Reject::ArbiterNotAppointed)
    );
    w.appoint("f", 3, 4).unwrap();
    // an award to a third party (here the arbiter's friend 2) is refused
    assert_eq!(w.adjudicate("f", 4, &[kid(2)]), Err(Reject::NotParty));
    w.adjudicate("f", 4, &[kid(3)]).unwrap();
    assert_eq!(
        v(&w, "f", 3, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    assert_eq!(w.reg.object("f").unwrap().provenance.len(), 3);
}

#[test]
fn an_arbiter_who_is_a_party_is_refused() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    w.challenge("f", 3).unwrap();
    // 3 appoints itself? appoint refuses arbiter == party; and 1 appointing 3 is a party
    w.appoint("f", 1, 3).unwrap();
    assert_eq!(w.adjudicate("f", 3, &[kid(3)]), Err(Reject::BadValue));
}

#[test]
fn withdrawing_every_claim_restores_the_prior_holding() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    w.challenge("f", 3).unwrap();
    let r = rec(
        Kind::Withdraw,
        w.nonce("f"),
        vec![("object", s("f")), ("challenger", s(&kid(3)))],
        &[&pk(3)],
    );
    // someone else cannot withdraw it
    let forged = rec(
        Kind::Withdraw,
        w.nonce("f"),
        vec![("object", s("f")), ("challenger", s(&kid(3)))],
        &[&pk(1)],
    );
    assert_eq!(w.apply(&forged), Err(Reject::MissingSignature));
    w.apply(&r).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    // replaying the challenge does not re-open it
    let replay = rec(
        Kind::Challenge,
        1,
        vec![
            ("object", s("f")),
            ("challenger", s(&kid(3))),
            ("grounds", s(&"ef".repeat(32))),
        ],
        &[&pk(3)],
    );
    assert_eq!(w.apply(&replay), Err(Reject::StaleVersion));
}

// ---------------------------------------------------------------- joint

#[test]
fn joint_title_needs_the_joint_rule() {
    let mut w = W::with(3);
    w.own("f", 1, 3);
    w.transfer("f", &[kid(1), kid(2)], &[&pk(1), &pk(2)])
        .unwrap();
    let d = w.reg.decide("f", &kid(1), Access::Exclusive, w.now);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Defer, Reason::JointRuleRequired)
    );
    assert_eq!(d.route_to, vec![kid(2)]);
    // a mandate by one co-owner alone
    assert_eq!(
        w.mandate("f", 1, LATER, &[&pk(1)]),
        Err(Reject::MissingSignature)
    );
    // a mandate for a non-holder
    assert_eq!(
        w.mandate("f", 3, LATER, &[&pk(1), &pk(2), &pk(3)]),
        Err(Reject::NotHolder)
    );
    w.mandate("f", 1, LATER, &[&pk(1), &pk(2)]).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::JointMandate)
    );
    assert_eq!(v(&w, "f", 2, Access::Exclusive).0, Verdict::Defer);
    // expiry
    let saved = w.now;
    w.at(LATER);
    assert_eq!(v(&w, "f", 1, Access::Exclusive).0, Verdict::Defer);
    w.at(saved);
    // any co-owner revokes, alone
    let r = rec(
        Kind::RevokeMandate,
        w.nonce("f"),
        vec![
            ("object", s("f")),
            ("actor", s(&kid(1))),
            ("by", s(&kid(2))),
        ],
        &[&pk(2)],
    );
    w.apply(&r).unwrap();
    assert_eq!(v(&w, "f", 1, Access::Exclusive).0, Verdict::Defer);
    // the revoked mandate cannot be replayed
    let replay = rec(
        Kind::JointMandate,
        w.nonce("f") - 2,
        vec![
            ("object", s("f")),
            ("actor", s(&kid(1))),
            ("expires_at_ms", n(LATER as u64)),
        ],
        &[&pk(1), &pk(2)],
    );
    assert_eq!(w.apply(&replay), Err(Reject::StaleVersion));
    // and the joint chain root DEFERs (no owner is picked)
    let d = w.reg.decide_root("f", &kid(1), Access::Exclusive, w.now);
    assert_eq!(d.verdict, Verdict::Defer);
}

// ---------------------------------------------------------------- commons

#[test]
fn commons_is_never_appropriated_or_exclusively_granted() {
    let mut w = W::with(3);
    assert_eq!(
        v(&w, "water:well-1", 1, Access::Use),
        (Verdict::Allow, Reason::CommonsAccess)
    );
    assert_eq!(
        v(&w, "water:well-1", 1, Access::Exclusive),
        (Verdict::Deny, Reason::CommonsNonExclusive)
    );
    assert_eq!(v(&w, "air", 2, Access::Exclusive).0, Verdict::Deny);
    assert_eq!(w.acquire("water:well-1", 1, 2), Err(Reject::Commons));
    // dedication by the owner is one way
    w.own("park", 1, 2);
    let r = rec(
        Kind::DedicateCommons,
        w.nonce("park"),
        vec![("object", s("park"))],
        &[&pk(1)],
    );
    w.apply(&r).unwrap();
    assert_eq!(v(&w, "park", 1, Access::Exclusive).0, Verdict::Deny);
    assert_eq!(v(&w, "park", 3, Access::Use).0, Verdict::Allow);
    assert_eq!(
        w.transfer("park", &[kid(1)], &[&pk(1)]),
        Err(Reject::Commons)
    );
    assert_eq!(w.acquire("park", 3, 2), Err(Reject::Commons));
    assert_eq!(w.challenge("park", 3), Err(Reject::Commons));
    // no chain can be rooted over commons
    let d = w.reg.decide_root("park", &kid(1), Access::Use, w.now);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Defer, Reason::CommonsNoRoot)
    );
    assert_eq!(
        w.reg
            .decide_root("water:w", &kid(1), Access::Exclusive, w.now)
            .verdict,
        Verdict::Deny
    );
}

// ---------------------------------------------------------------- look-through

#[test]
fn entity_holdings_resolve_to_living_human_roots() {
    let mut w = W::with(3);
    w.entity("entity:co", "private", &[kid(1)], &[&pk(1)])
        .unwrap();
    w.own("f", 1, 2);
    w.transfer("f", &["entity:co".to_string()], &[&pk(1)])
        .unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    // nominee chain
    w.entity(
        "entity:nominee",
        "private",
        &["entity:co".to_string()],
        &[&pk(1)],
    )
    .unwrap();
    w.transfer("f", &["entity:nominee".to_string()], &[&pk(1)])
        .unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    // two roots behind one entity: joint rule
    w.entity("entity:jv", "private", &[kid(1), kid(2)], &[&pk(1), &pk(2)])
        .unwrap();
    w.transfer("f", &["entity:jv".to_string()], &[&pk(1), &pk(2)])
        .unwrap();
    assert_eq!(
        v(&w, "f", 2, Access::Exclusive),
        (Verdict::Defer, Reason::JointRuleRequired)
    );
    // members must consent to being members
    assert_eq!(
        w.entity("entity:x", "private", &[kid(3)], &[&pk(1)]),
        Err(Reject::MissingSignature)
    );
}

#[test]
fn state_class_entities_never_hold() {
    let mut w = W::with(3);
    w.entity("entity:state", "state", &[kid(3)], &[&pk(3)])
        .unwrap();
    w.own("f", 1, 2);
    assert_eq!(
        w.transfer("f", &["entity:state".to_string()], &[&pk(1), &pk(3)]),
        Err(Reject::LookThrough)
    );
    // nor through a private wrapper
    assert_eq!(
        w.entity(
            "entity:front",
            "private",
            &["entity:state".to_string()],
            &[&pk(3)]
        ),
        Err(Reject::LookThrough)
    );
}

#[test]
fn cycles_nominee_loops_and_deep_chains_are_rejected() {
    let mut w = W::with(2);
    w.entity("entity:a", "private", &[kid(1)], &[&pk(1)])
        .unwrap();
    w.entity("entity:b", "private", &["entity:a".to_string()], &[&pk(1)])
        .unwrap();
    let r = rec(
        Kind::AmendEntity,
        1,
        vec![("entity", s("entity:a")), ("members", l(&["entity:b"]))],
        &[&pk(1)],
    );
    assert_eq!(w.apply(&r), Err(Reject::LookThrough));
    let r = rec(
        Kind::AmendEntity,
        1,
        vec![("entity", s("entity:a")), ("members", l(&["entity:a"]))],
        &[&pk(1)],
    );
    assert_eq!(w.apply(&r), Err(Reject::LookThrough));
    // depth: e0 <- e1 <- ... ; MAX_LOOK_THROUGH entities deep is the limit
    let mut prev = kid(2);
    let mut last_ok = String::new();
    let mut refused = false;
    for i in 0..12 {
        let id = format!("entity:d{i}");
        match w.entity(&id, "private", &[prev.clone()], &[&pk(2)]) {
            Ok(_) => {
                last_ok = id.clone();
                prev = id;
            }
            Err(e) => {
                assert_eq!(e, Reject::LookThrough);
                refused = true;
                break;
            }
        }
    }
    assert!(refused);
    assert_eq!(w.reg.roots(&last_ok).unwrap().len(), 1);
}

#[test]
fn roots_is_linear_on_diamonds() {
    let mut w = W::with(1);
    // a diamond lattice 8 deep, 8 wide: exponential paths, linear work
    let mut layer: Vec<String> = vec![kid(1)];
    for d in 0..7 {
        let mut next = vec![];
        for j in 0..8 {
            let id = format!("entity:l{d}x{j}");
            w.entity(&id, "private", &layer, &[&pk(1)]).unwrap();
            next.push(id);
        }
        layer = next;
    }
    assert_eq!(w.reg.roots(&layer[0]).unwrap().len(), 1);
}

// ---------------------------------------------------------------- death and incapacity

#[test]
fn death_lapses_delegation_and_freezes_the_estate() {
    let mut w = W::with(4);
    w.own("f", 1, 2);
    // a will registered while alive
    let r = rec(
        Kind::Will,
        w.nonce("f"),
        vec![
            ("object", s("f")),
            ("testator", s(&kid(1))),
            ("heirs", l(&[kid(3)])),
        ],
        &[&pk(1)],
    );
    w.apply(&r).unwrap();
    let pdp = BuiltinPdp::new(vec![], false);
    let chain = chain_to(&pk(1), "agent:x", &["f"], &[Right::Execute]);
    let req = dos_authority::Request {
        actor: "agent:x",
        resource: "f",
        rights: RightSet::of(&[Right::Execute]),
        tool: None,
        purpose: None,
        data_labels: &[],
    };
    let revs = NoRevs;
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &req,
            Access::Exclusive,
            &revs,
            w.now
        )
        .0,
        Verdict::Allow
    );
    w.attest(Kind::AttestDeath, 1, &[]).unwrap();
    // the dead principal acts no more, its agents neither
    assert_eq!(
        v(&w, "f", 1, Access::Use),
        (Verdict::Deny, Reason::PrincipalDeceased)
    );
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &req,
            Access::Exclusive,
            &revs,
            w.now
        )
        .0,
        Verdict::Deny
    );
    // nobody else gets the estate by default: DEFER
    assert_eq!(
        v(&w, "f", 2, Access::Exclusive),
        (Verdict::Defer, Reason::Estate)
    );
    // a will cannot be made after death
    let late = rec(
        Kind::Will,
        w.nonce("f"),
        vec![
            ("object", s("f")),
            ("testator", s(&kid(1))),
            ("heirs", l(&[kid(2)])),
        ],
        &[&pk(1)],
    );
    assert_eq!(w.apply(&late), Err(Reject::NotLiving));
    // a stolen key of the dead signs nothing
    assert_eq!(
        w.transfer("f", &[kid(2)], &[&pk(1), &pk(2)]),
        Err(Reject::Estate)
    );
    // the heir of the registered will accepts
    let wrong = rec(
        Kind::Succession,
        w.nonce("f"),
        vec![("object", s("f")), ("deceased", s(&kid(1)))],
        &[&pk(2)],
    );
    assert_eq!(w.apply(&wrong), Err(Reject::MissingSignature));
    let r = rec(
        Kind::Succession,
        w.nonce("f"),
        vec![("object", s("f")), ("deceased", s(&kid(1)))],
        &[&pk(3)],
    );
    w.apply(&r).unwrap();
    assert_eq!(
        v(&w, "f", 3, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    // death is final
    assert_eq!(
        w.attest(Kind::RestoreCapacity, 1, &[&pk(1)]),
        Err(Reject::BadValue)
    );
}

#[test]
fn an_estate_without_a_will_stays_frozen_unless_the_deceased_appointed_the_arbiter() {
    let mut w = W::with(4);
    w.own("f", 1, 2);
    w.own("g", 1, 2);
    w.appoint("g", 1, 4).unwrap();
    w.attest(Kind::AttestDeath, 1, &[]).unwrap();
    assert_eq!(
        w.apply(&rec(
            Kind::Succession,
            w.nonce("f"),
            vec![("object", s("f")), ("deceased", s(&kid(1)))],
            &[&pk(3)]
        )),
        Err(Reject::NoWill)
    );
    // f: heir 3 claims, appoints 4; the deceased never appointed: frozen
    w.challenge("f", 3).unwrap();
    w.appoint("f", 3, 4).unwrap();
    assert_eq!(
        w.adjudicate("f", 4, &[kid(3)]),
        Err(Reject::ArbiterNotAppointed)
    );
    assert_eq!(v(&w, "f", 3, Access::Exclusive).0, Verdict::Defer);
    // g: the deceased appointed 4 while alive (at this title version); a claim bumps the
    // version, so even that appointment no longer matches: still frozen
    w.challenge("g", 3).unwrap();
    w.appoint("g", 3, 4).unwrap();
    assert_eq!(
        w.adjudicate("g", 4, &[kid(3)]),
        Err(Reject::ArbiterNotAppointed)
    );
}

#[test]
fn incapacity_suspends_and_restoration_needs_the_person() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    w.attest(Kind::AttestIncapacity, 1, &[]).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Use),
        (Verdict::Deny, Reason::PrincipalIncapacitated)
    );
    assert_eq!(
        v(&w, "f", 2, Access::Exclusive),
        (Verdict::Defer, Reason::RootIncapacitated)
    );
    // attestors alone cannot restore
    assert_eq!(
        w.attest(Kind::RestoreCapacity, 1, &[]),
        Err(Reject::MissingSignature)
    );
    w.attest(Kind::RestoreCapacity, 1, &[&pk(1)]).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
}

// ---------------------------------------------------------------- artifacts

struct NoRevs;
impl dos_core::store::RevocationSource for NoRevs {
    fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, dos_core::store::StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _: &str) -> Result<u64, dos_core::store::StoreError> {
        Ok(0)
    }
}

#[test]
fn artifacts_vest_in_the_delegating_principal_never_the_agent() {
    let mut w = W::with(3);
    let agent = pk(30);
    let chain = chain_to(&pk(1), &agent.kid().to_hex(), &["doc:*"], &[Right::Write]);
    artifact(&mut w, "doc:1", &agent, &chain).unwrap();
    let e = w.reg.object("doc:1").unwrap();
    match &e.title {
        Title::Held { holders, .. } => {
            assert_eq!(holders.iter().cloned().collect::<Vec<_>>(), vec![kid(1)])
        }
        t => panic!("{t:?}"),
    }
    // usable at once (creation has no window)
    assert_eq!(
        v(&w, "doc:1", 1, Access::Exclusive),
        (Verdict::Allow, Reason::Owner)
    );
    // the agent is nobody
    let d = w
        .reg
        .decide("doc:1", &agent.kid().to_hex(), Access::Use, w.now);
    assert_eq!(d.verdict, Verdict::Deny);
    // a sub-delegated chain: still the root principal
    let mid = pk(2);
    let chain = chain2(&pk(1), &mid, &agent.kid().to_hex(), &["doc:*"]);
    artifact(&mut w, "doc:2", &agent, &chain).unwrap();
    assert_eq!(v(&w, "doc:2", 1, Access::Exclusive).0, Verdict::Allow);
    assert_eq!(v(&w, "doc:2", 2, Access::Exclusive).0, Verdict::Defer);
}

#[test]
fn artifact_evidence_must_be_a_real_chain_to_this_agent() {
    let mut w = W::with(3);
    let agent = pk(30);
    let other = pk(31);
    // leaf to another agent
    let chain = chain_to(&pk(1), &other.kid().to_hex(), &["doc:*"], &[Right::Write]);
    assert_eq!(
        artifact(&mut w, "doc:1", &agent, &chain),
        Err(Reject::ChainScope)
    );
    // no write right
    let chain = chain_to(&pk(1), &agent.kid().to_hex(), &["doc:*"], &[Right::Read]);
    assert_eq!(
        artifact(&mut w, "doc:1", &agent, &chain),
        Err(Reject::ChainScope)
    );
    // outside the delegated scope
    let chain = chain_to(&pk(1), &agent.kid().to_hex(), &["doc:*"], &[Right::Write]);
    assert_eq!(
        artifact(&mut w, "mail:1", &agent, &chain),
        Err(Reject::ChainScope)
    );
    // rooted at an unregistered key (the operator)
    let chain = chain_to(
        &operator(),
        &agent.kid().to_hex(),
        &["doc:*"],
        &[Right::Write],
    );
    assert_eq!(
        artifact(&mut w, "doc:1", &agent, &chain),
        Err(Reject::BadChain)
    );
    // the agent's own self-issued chain: the agent is not a person, so no anchor
    let chain = chain_to(&agent, &agent.kid().to_hex(), &["doc:*"], &[Right::Write]);
    assert_eq!(
        artifact(&mut w, "doc:1", &agent, &chain),
        Err(Reject::BadChain)
    );
    // signed by another key than the agent's
    let chain = chain_to(&pk(1), &agent.kid().to_hex(), &["doc:*"], &[Right::Write]);
    let r = rec(
        Kind::CreateArtifact,
        0,
        vec![
            ("artifact", s("doc:1")),
            ("agent_key", s(&agent.verifying_key().to_hex())),
            ("chain", chain_value(&chain)),
        ],
        &[&other],
    );
    assert!(matches!(
        w.apply(&r),
        Err(Reject::UnknownSigner) | Err(Reject::MissingSignature)
    ));
    // a dead principal's chain has lapsed
    w.attest(Kind::AttestDeath, 1, &[]).unwrap();
    assert_eq!(
        artifact(&mut w, "doc:1", &agent, &chain),
        Err(Reject::BadChain)
    );
    assert!(w.reg.object("doc:1").is_none());
}

#[test]
fn an_artifact_named_like_an_existing_object_opens_a_dispute() {
    let mut w = W::with(3);
    w.own("doc:1", 2, 3);
    let agent = pk(30);
    let chain = chain_to(&pk(1), &agent.kid().to_hex(), &["doc:*"], &[Right::Write]);
    artifact(&mut w, "doc:1", &agent, &chain).unwrap();
    assert_eq!(
        v(&w, "doc:1", 2, Access::Exclusive),
        (Verdict::Defer, Reason::Disputed)
    );
}

#[test]
fn artifact_creation_checks_live_revocation_at_admission() {
    let mut w = W::with(2);
    let agent = pk(30);
    let chain = chain_to(&pk(1), &agent.kid().to_hex(), &["doc:*"], &[Right::Write]);
    struct All;
    impl dos_core::store::RevocationSource for All {
        fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, dos_core::store::StoreError> {
            Ok(true)
        }
        fn min_epoch(&self, _: &str) -> Result<u64, dos_core::store::StoreError> {
            Ok(0)
        }
    }
    struct Down;
    impl dos_core::store::RevocationSource for Down {
        fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, dos_core::store::StoreError> {
            Err(dos_core::store::StoreError::Unavailable)
        }
        fn min_epoch(&self, _: &str) -> Result<u64, dos_core::store::StoreError> {
            Err(dos_core::store::StoreError::Unavailable)
        }
    }
    let r = rec(
        Kind::CreateArtifact,
        0,
        vec![
            ("artifact", s("doc:1")),
            ("agent_key", s(&agent.verifying_key().to_hex())),
            ("chain", chain_value(&chain)),
        ],
        &[&agent],
    );
    let ctx = dos_registry::Ctx {
        revocations: Some(&All),
    };
    assert_eq!(w.reg.apply(&r, w.now, &ctx), Err(Reject::BadChain));
    let ctx = dos_registry::Ctx {
        revocations: Some(&Down),
    };
    assert_eq!(w.reg.apply(&r, w.now, &ctx), Err(Reject::StoreUnavailable));
    assert!(w.reg.object("doc:1").is_none());
}

// ---------------------------------------------------------------- chain verdict (E15)

#[test]
fn owned_chain_verdict_needs_a_decidable_owner() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    let pdp = BuiltinPdp::new(vec![], false);
    let revs = NoRevs;
    let req = |r: &'static str| dos_authority::Request {
        actor: "agent:x",
        resource: r,
        rights: RightSet::of(&[Right::Execute]),
        tool: None,
        purpose: None,
        data_labels: &[],
    };
    let chain = chain_to(&pk(1), "agent:x", &["f", "g", "water:w"], &[Right::Execute]);
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &req("f"),
            Access::Exclusive,
            &revs,
            w.now
        ),
        (Verdict::Allow, "owner")
    );
    // nobody's: DEFER, not the root's
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &req("g"),
            Access::Exclusive,
            &revs,
            w.now
        )
        .0,
        Verdict::Defer
    );
    // commons: DEFER for use, DENY for exclusive
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &req("water:w"),
            Access::Use,
            &revs,
            w.now
        )
        .0,
        Verdict::Defer
    );
    // someone else's: DENY
    let chain3 = chain_to(&pk(3), "agent:x", &["f"], &[Right::Execute]);
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain3,
            &req("f"),
            Access::Exclusive,
            &revs,
            w.now
        ),
        (Verdict::Deny, "not_owner")
    );
    // disputed: DEFER even for the holder's chain
    w.challenge("f", 3).unwrap();
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &req("f"),
            Access::Exclusive,
            &revs,
            w.now
        )
        .0,
        Verdict::Defer
    );
    // no verified registry: DENY
    assert_eq!(
        chain_verdict(
            None,
            &pdp,
            &chain,
            &req("f"),
            Access::Exclusive,
            &revs,
            w.now
        )
        .0,
        Verdict::Deny
    );
    // a chain the PDP refuses (wrong actor) is DENY before any title question
    let mut r = req("f");
    r.actor = "agent:y";
    assert_eq!(
        chain_verdict(
            Some(&w.reg),
            &pdp,
            &chain,
            &r,
            Access::Exclusive,
            &revs,
            w.now
        )
        .0,
        Verdict::Deny
    );
}

// ---------------------------------------------------------------- PEP adapter

#[test]
fn registry_is_a_title_source() {
    use dos_pep::{TitleQuery, TitleSource};
    let mut w = W::with(2);
    w.own("f", 1, 2);
    let (k1, k2) = (kid(1), kid(2));
    let q1 = TitleQuery {
        object: "f",
        principal: &k1,
        access: dos_pep::Access::Exclusive,
    };
    let q2 = TitleQuery {
        object: "f",
        principal: &k2,
        access: dos_pep::Access::Exclusive,
    };
    let q3 = TitleQuery {
        object: "f",
        principal: "x",
        access: dos_pep::Access::Use,
    };
    assert_eq!(w.reg.title_verdict(&q1, w.now), Ok(Verdict::Allow));
    assert_eq!(w.reg.title_verdict(&q2, w.now), Ok(Verdict::Defer));
    assert_eq!(w.reg.title_verdict(&q3, w.now), Ok(Verdict::Deny));
}

#[test]
fn a_dead_persons_key_cannot_accept_or_sign() {
    let mut w = W::with(3);
    w.own("f", 1, 2);
    w.attest(Kind::AttestDeath, 3, &[]).unwrap();
    // the dead recipient's (stolen) key signs the acceptance: refused
    assert_eq!(
        w.transfer("f", &[kid(3)], &[&pk(1), &pk(3)]),
        Err(Reject::SignerNotLiving)
    );
    assert_eq!(v(&w, "f", 1, Access::Exclusive), (Verdict::Allow, Reason::Owner));
}

#[test]
fn a_mandate_lapses_when_the_roots_behind_an_entity_change() {
    let mut w = W::with(3);
    w.entity("entity:jv", "private", &[kid(1), kid(2)], &[&pk(1), &pk(2)])
        .unwrap();
    w.own("f", 1, 3);
    w.transfer("f", &["entity:jv".to_string()], &[&pk(1), &pk(2)])
        .unwrap();
    w.mandate("f", 1, LATER, &[&pk(1), &pk(2)]).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Allow, Reason::JointMandate)
    );
    // a third member joins: the title version is unchanged, the root set is not
    let r = rec(
        Kind::AmendEntity,
        1,
        vec![
            ("entity", s("entity:jv")),
            ("members", l(&[kid(1), kid(2), kid(3)])),
        ],
        &[&pk(1), &pk(2), &pk(3)],
    );
    w.apply(&r).unwrap();
    assert_eq!(
        v(&w, "f", 1, Access::Exclusive),
        (Verdict::Defer, Reason::JointRuleRequired)
    );
}