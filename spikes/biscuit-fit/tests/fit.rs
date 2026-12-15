//! Fit tests: Decision OS authority semantics modelled in biscuit-auth 6.0.0.

use std::collections::HashMap;

use biscuit_auth::builder::BlockBuilder;
use biscuit_auth::format::schema;
use biscuit_auth::{Algorithm, AuthorizerBuilder, Biscuit, KeyPair, PublicKey};
use biscuit_fit::model::*;
use prost::Message;

const NB: u64 = 1_796_000_000;
const NOW: u64 = NB + 1_000;
const EXP: u64 = NB + 86_400;
const FP: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn root_grant<'a>(grants: &'a [(&'a str, &'a str)], actors: &'a [&'a str]) -> RootGrant<'a> {
    RootGrant {
        owner: "alice",
        grants,
        not_before: NB,
        expires: EXP,
        remaining: 3,
        epoch: 1,
        actors,
    }
}

fn anchor(root: &KeyPair) -> Anchor {
    Anchor {
        key: root.public(),
        domain: vec!["files:/alice/".to_string()],
        kind: OwnerKind::Human,
    }
}

fn req<'a>(actor: &'a str, resource: &'a str, right: &'a str) -> Request<'a> {
    Request {
        actor,
        resource,
        right,
        now: NOW,
        fingerprint: FP,
    }
}

const RW: &[(&str, &str)] = &[("files:/alice/", "read"), ("files:/alice/", "write")];
const A1: &[&str] = &["agent-1"];

fn base(root: &KeyPair) -> Biscuit {
    issue_root(root, &root_grant(RW, A1)).unwrap()
}

fn bytes(t: &Biscuit) -> Vec<u8> {
    t.to_vec().unwrap()
}

fn ok(t: &Biscuit, a: &Anchor, r: &Request) -> bool {
    decide(&bytes(t), a, r, &Trusted::default()).is_ok()
}

// ---------- (1) OWNER-DOMAIN and narrowing-only attenuation ----------

#[test]
fn f1_owner_root_allows_inside_domain() {
    let root = KeyPair::new();
    let t = base(&root);
    assert!(ok(&t, &anchor(&root), &req("agent-1", "files:/alice/a.txt", "read")));
}

#[test]
fn f1_resource_outside_grant_denied() {
    let root = KeyPair::new();
    let t = base(&root);
    assert!(!ok(&t, &anchor(&root), &req("agent-1", "files:/bob/a.txt", "read")));
}

#[test]
fn owner_domain_root_grant_outside_domain_refused() {
    let root = KeyPair::new();
    let g: &[(&str, &str)] = &[("files:/alice/", "read"), ("files:/bob/", "read")];
    let t = issue_root(&root, &root_grant(g, A1)).unwrap();
    // Even a request inside the domain is refused: the chain itself is out of domain.
    assert!(!ok(&t, &anchor(&root), &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn owner_domain_star_root_under_narrow_domain_refused() {
    let root = KeyPair::new();
    let g: &[(&str, &str)] = &[("", "read")]; // our "*"
    let t = issue_root(&root, &root_grant(g, A1)).unwrap();
    assert!(!ok(&t, &anchor(&root), &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn owner_domain_machine_anchor_refused() {
    let root = KeyPair::new();
    let t = base(&root);
    let mut a = anchor(&root);
    a.kind = OwnerKind::Machine;
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn owner_domain_empty_domain_refused() {
    let root = KeyPair::new();
    let t = base(&root);
    let mut a = anchor(&root);
    a.domain.clear();
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn owner_domain_narrowed_after_issuance_refuses() {
    let root = KeyPair::new();
    let t = base(&root);
    let mut a = anchor(&root);
    a.domain = vec!["files:/alice/docs/".to_string()];
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/docs/a", "read")));
}

#[test]
fn owner_domain_multiple_items() {
    let root = KeyPair::new();
    let g: &[(&str, &str)] = &[("files:/alice/", "read"), ("mail:alice/", "read")];
    let t = issue_root(&root, &root_grant(g, A1)).unwrap();
    let mut a = anchor(&root);
    a.domain.push("mail:alice/".to_string());
    assert!(ok(&t, &a, &req("agent-1", "mail:alice/inbox", "read")));
}

#[test]
fn wrong_root_key_refused() {
    let root = KeyPair::new();
    let other = KeyPair::new();
    let t = base(&root);
    assert!(!ok(&t, &anchor(&other), &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn attenuation_narrows_resource_and_rights() {
    let root = KeyPair::new();
    let t = attenuate(
        &base(&root),
        &Narrow {
            prefix: Some("files:/alice/docs/"),
            rights: Some(&["read"]),
            ..Default::default()
        },
    )
    .unwrap();
    let a = anchor(&root);
    assert!(ok(&t, &a, &req("agent-1", "files:/alice/docs/x", "read")));
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/docs/x", "write")));
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/other", "read")));
}

#[test]
fn attenuation_block_facts_cannot_widen() {
    let root = KeyPair::new();
    let g: &[(&str, &str)] = &[("files:/alice/docs/", "read")];
    let t = issue_root(&root, &root_grant(g, A1)).unwrap();
    // A delegate appends a block that asserts a wider grant, a min_epoch and an
    // anchor_kind. None of it is trusted by the authorizer or the authority block.
    let evil = BlockBuilder::new()
        .code(
            r#"grant("files:/alice/", "write"); grant("files:/alice/", "read");
               anchor_kind("human"); delegation_depth(0);"#,
        )
        .unwrap();
    let t = t.append(evil).unwrap();
    let a = anchor(&root);
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/x", "read")));
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/docs/x", "write")));
    assert!(ok(&t, &a, &req("agent-1", "files:/alice/docs/x", "read")));
}

#[test]
fn truncated_or_spliced_chain_refused() {
    let root = KeyPair::new();
    let t = attenuate(&base(&root), &Narrow { prefix: Some("files:/alice/docs/"), ..Default::default() }).unwrap();
    let mut p = schema::Biscuit::decode(bytes(&t).as_slice()).unwrap();
    // Drop the narrowing block (truncation to widen): signature chain breaks.
    p.blocks.clear();
    let mut out = Vec::new();
    p.encode(&mut out).unwrap();
    assert!(decide(&out, &anchor(&root), &req("agent-1", "files:/alice/x", "read"), &Trusted::default()).is_err());
}

// ---------- (2) not_before and remaining-depth counter (E16) ----------

#[test]
fn e16_not_before_enforced() {
    let root = KeyPair::new();
    let t = base(&root);
    let mut r = req("agent-1", "files:/alice/a", "read");
    r.now = NB - 1;
    assert!(!ok(&t, &anchor(&root), &r));
}

#[test]
fn e16_child_interval_intersects_parent() {
    let root = KeyPair::new();
    // Child tries to start earlier and end later than the root.
    let t = attenuate(
        &base(&root),
        &Narrow {
            not_before: Some(NB - 1_000),
            expires: Some(EXP + 1_000),
            ..Default::default()
        },
    )
    .unwrap();
    let a = anchor(&root);
    let mut r = req("agent-1", "files:/alice/a", "read");
    r.now = NB - 10;
    assert!(!ok(&t, &a, &r), "child cannot move not_before earlier");
    r.now = EXP + 10;
    assert!(!ok(&t, &a, &r), "child cannot extend expiry");
    // Child that narrows: later start.
    let t2 = attenuate(&base(&root), &Narrow { not_before: Some(NOW + 10), ..Default::default() }).unwrap();
    assert!(!ok(&t2, &a, &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn e16_depth_counter_from_root() {
    let root = KeyPair::new();
    let g = RootGrant { remaining: 2, ..root_grant(RW, A1) };
    let t0 = issue_root(&root, &g).unwrap();
    let t1 = attenuate(&t0, &Narrow::default()).unwrap();
    let t2 = attenuate(&t1, &Narrow::default()).unwrap();
    let t3 = attenuate(&t2, &Narrow::default()).unwrap();
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "read");
    assert!(ok(&t2, &a, &r));
    assert!(!ok(&t3, &a, &r), "third delegation exceeds remaining=2");
}

#[test]
fn e16_depth_counter_child_lowers_and_cannot_raise() {
    let root = KeyPair::new();
    let t0 = base(&root); // remaining 3
    let t1 = attenuate(&t0, &Narrow { remaining: Some(0), ..Default::default() }).unwrap();
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "read");
    assert!(ok(&t1, &a, &r));
    let t2 = attenuate(&t1, &Narrow { remaining: Some(10), ..Default::default() }).unwrap();
    assert!(!ok(&t2, &a, &r), "remaining 0 forbids any further block, a raise does not help");
}

#[test]
fn e16_depth_fact_absent_fails_closed() {
    // A verifier that forgets to inject delegation_depth: the root check fails.
    let root = KeyPair::new();
    let t = base(&root);
    let mut a = AuthorizerBuilder::new()
        .set_limits(limits())
        .code(
            r#"time(2026-12-01T00:00:00Z); actor("agent-1"); resource("files:/alice/a");
               operation("read");
               allow if resource($r), operation($op), grant($p, $op), $r.starts_with($p);"#,
        )
        .unwrap()
        .build(&t)
        .unwrap();
    assert!(a.authorize().is_err());
}

#[test]
fn f4_subdelegation_to_new_actor_needs_explicit_grant() {
    let root = KeyPair::new();
    let a = anchor(&root);
    // Root names only agent-1: agent-1 cannot hand the token to agent-2.
    let t = attenuate(&base(&root), &Narrow { actors: Some(&["agent-2"]), ..Default::default() }).unwrap();
    assert!(!ok(&t, &a, &req("agent-2", "files:/alice/a", "read")));
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/a", "read")));
    // Root names both: narrowing to agent-2 works.
    let both: &[&str] = &["agent-1", "agent-2"];
    let t = issue_root(&root, &root_grant(RW, both)).unwrap();
    let t = attenuate(&t, &Narrow { actors: Some(&["agent-2"]), ..Default::default() }).unwrap();
    assert!(ok(&t, &a, &req("agent-2", "files:/alice/a", "read")));
    assert!(!ok(&t, &a, &req("agent-1", "files:/alice/a", "read")));
}

// ---------- (3) expiry, revocation ids, epoch ----------

#[test]
fn expiry_at_and_after_refused() {
    let root = KeyPair::new();
    let t = base(&root);
    let a = anchor(&root);
    let mut r = req("agent-1", "files:/alice/a", "read");
    r.now = EXP - 1;
    assert!(ok(&t, &a, &r));
    r.now = EXP;
    assert!(!ok(&t, &a, &r));
}

#[test]
fn revocation_of_any_ancestor_kills_descendants() {
    let root = KeyPair::new();
    let t1 = attenuate(&base(&root), &Narrow::default()).unwrap();
    let t2 = attenuate(&t1, &Narrow::default()).unwrap();
    let ids = t2.revocation_identifiers();
    assert_eq!(ids.len(), 3);
    // Ids are prefix-stable: t1's ids are a prefix of t2's.
    assert_eq!(t1.revocation_identifiers()[..], ids[..2]);
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "read");
    for id in &ids {
        let mut tr = Trusted::default();
        tr.revoked.insert(id.clone());
        assert_eq!(decide(&bytes(&t2), &a, &r, &tr), Err(Refusal::Revoked));
    }
    let mut tr = Trusted::default();
    tr.revoked.insert(vec![0u8; 64]);
    assert!(decide(&bytes(&t2), &a, &r, &tr).is_ok());
}

#[test]
fn stale_epoch_refused() {
    let root = KeyPair::new();
    let t = base(&root); // epoch 1
    let tr = Trusted { min_epoch: 2, ..Default::default() };
    assert!(decide(&bytes(&t), &anchor(&root), &req("agent-1", "files:/alice/a", "read"), &tr).is_err());
}

// ---------- (4) consent as third-party block, k-of-n ----------

#[test]
fn f5_consent_required_and_bound_to_fingerprint() {
    let root = KeyPair::new();
    let alice = KeyPair::new();
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "write");
    let rule = ConsentRule { owners: &[alice.public()], k: 1 };
    let t = base(&root);
    let tr = Trusted::default();
    assert!(decide_with(&bytes(&t), &a, &r, &tr, Some(&rule)).is_err(), "silence is not consent");
    let tc = owner_consent(&t, &alice.private(), FP, EXP).unwrap();
    assert!(decide_with(&bytes(&tc), &a, &r, &tr, Some(&rule)).is_ok());
    // Consent for a different action fingerprint.
    let tw = owner_consent(&t, &alice.private(), "00ff", EXP).unwrap();
    assert!(decide_with(&bytes(&tw), &a, &r, &tr, Some(&rule)).is_err());
    // Consent signed by someone else.
    let mallory = KeyPair::new();
    let tm = owner_consent(&t, &mallory.private(), FP, EXP).unwrap();
    assert!(decide_with(&bytes(&tm), &a, &r, &tr, Some(&rule)).is_err());
    // Consent window over.
    let te = owner_consent(&t, &alice.private(), FP, NOW).unwrap();
    assert!(decide_with(&bytes(&te), &a, &r, &tr, Some(&rule)).is_err());
}

#[test]
fn f5_consent_fact_from_agent_or_root_does_not_count() {
    let root = KeyPair::new();
    let alice = KeyPair::new();
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "write");
    let rule = ConsentRule { owners: &[alice.public()], k: 1 };
    let tr = Trusted::default();
    // Agent block asserts consent.
    let t = base(&root)
        .append(BlockBuilder::new().code(format!("consent(\"{FP}\");")).unwrap())
        .unwrap();
    assert!(decide_with(&bytes(&t), &a, &r, &tr, Some(&rule)).is_err());
    // Authority block asserts consent (root key is not the consent key).
    let t = Biscuit::builder()
        .code(format!(
            "consent(\"{FP}\"); grant(\"files:/alice/\", \"write\"); epoch(1);"
        ))
        .unwrap()
        .build(&root)
        .unwrap();
    assert!(decide_with(&bytes(&t), &a, &r, &tr, Some(&rule)).is_err());
}

#[test]
fn f5_consent_cannot_be_transplanted_to_another_token() {
    let root = KeyPair::new();
    let alice = KeyPair::new();
    let t1 = base(&root);
    let t2 = base(&root);
    let block = t1
        .third_party_request()
        .unwrap()
        .create_block(&alice.private(), BlockBuilder::new().code(format!("consent(\"{FP}\");")).unwrap())
        .unwrap();
    let res = t2.append_third_party(alice.public(), block);
    let refused = match res {
        Err(_) => true,
        Ok(t) => decide_with(
            &bytes(&t),
            &anchor(&root),
            &req("agent-1", "files:/alice/a", "write"),
            &Trusted::default(),
            Some(&ConsentRule { owners: &[alice.public()], k: 1 }),
        )
        .is_err(),
    };
    assert!(refused);
}

#[test]
fn joint_ownership_two_of_three() {
    let root = KeyPair::new();
    let o: Vec<KeyPair> = (0..3).map(|_| KeyPair::new()).collect();
    let pubs: Vec<PublicKey> = o.iter().map(|k| k.public()).collect();
    let rule = ConsentRule { owners: &pubs, k: 2 };
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "write");
    let tr = Trusted::default();
    let t = base(&root);
    let t1 = owner_consent(&t, &o[0].private(), FP, EXP).unwrap();
    assert!(decide_with(&bytes(&t1), &a, &r, &tr, Some(&rule)).is_err(), "1 of 3");
    let t1b = owner_consent(&t1, &o[0].private(), FP, EXP).unwrap();
    assert!(decide_with(&bytes(&t1b), &a, &r, &tr, Some(&rule)).is_err(), "same owner twice");
    let t2 = owner_consent(&t1, &o[2].private(), FP, EXP).unwrap();
    assert!(decide_with(&bytes(&t2), &a, &r, &tr, Some(&rule)).is_ok(), "2 of 3");
    // Consent blocks do not consume delegation depth.
    assert_eq!(delegation_depth(&t2), 0);
}

#[test]
fn pitfall_pure_datalog_quorum_is_forgeable() {
    let root = KeyPair::new();
    let ka = KeyPair::new();
    let kb = KeyPair::new();
    let t = base(&root);
    // Owner A alone signs a block that also asserts B's approval.
    let block = t
        .third_party_request()
        .unwrap()
        .create_block(
            &ka.private(),
            BlockBuilder::new()
                .code(format!("consent(\"{FP}\"); approved_by(\"B\", \"{FP}\");"))
                .unwrap(),
        )
        .unwrap();
    let t = t.append_third_party(ka.public(), block).unwrap();
    let a = anchor(&root);
    let r = req("agent-1", "files:/alice/a", "write");
    let tr = Trusted::default();
    let owners = [("A", ka.public()), ("B", kb.public())];
    assert!(
        naive_quorum_check(&bytes(&t), &a, &r, &tr, &owners).is_ok(),
        "naive 2-of-2 Datalog check is satisfied by one owner: forgeable"
    );
    let rule = ConsentRule { owners: &[ka.public(), kb.public()], k: 2 };
    assert!(decide_with(&bytes(&t), &a, &r, &tr, Some(&rule)).is_err(), "host-counted quorum holds");
}

// ---------- (5) closed world: allow only from explicit facts ----------

#[test]
fn f1_no_policy_means_deny() {
    let root = KeyPair::new();
    let t = base(&root);
    let mut a = AuthorizerBuilder::new().set_limits(limits()).build(&t).unwrap();
    assert!(a.authorize().is_err());
}

#[test]
fn f1_no_grant_fact_means_deny() {
    let root = KeyPair::new();
    let g: &[(&str, &str)] = &[];
    let t = issue_root(&root, &root_grant(g, A1)).unwrap();
    assert!(!ok(&t, &anchor(&root), &req("agent-1", "files:/alice/a", "read")));
}

#[test]
fn f1_deny_policy_before_allow_wins_and_failed_check_beats_allow() {
    let root = KeyPair::new();
    let t = base(&root);
    let mut a = AuthorizerBuilder::new()
        .set_limits(limits())
        .code(r#"resource("x"); deny if resource("x"); allow if true;"#)
        .unwrap()
        .build(&t)
        .unwrap();
    assert!(a.authorize().is_err());
    let mut a = AuthorizerBuilder::new()
        .set_limits(limits())
        .code(r#"check if resource("y"); allow if true;"#)
        .unwrap()
        .build(&t)
        .unwrap();
    assert!(a.authorize().is_err());
}

// ---------- (6) strict Ed25519 ----------

fn identity_key_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = 1; // y = 1, x = 0: the identity point, small order
    b
}

#[test]
fn strict_identity_key_forgery_rejected_but_key_parses() {
    // Biscuit's PublicKey::from_bytes accepts a small-order key (no parse-time check).
    let id = PublicKey::from_bytes(&identity_key_bytes(), Algorithm::Ed25519);
    assert!(id.is_ok(), "biscuit accepts the identity point as a public key");
    let id = id.unwrap();
    // Classic forgery for A = identity: R = identity, S = 0 satisfies the cofactorless
    // equation for any message. biscuit-auth calls verify_strict, which rejects it.
    let root = KeyPair::new();
    let t = base(&root);
    let mut p = schema::Biscuit::decode(bytes(&t).as_slice()).unwrap();
    let mut sig = identity_key_bytes().to_vec();
    sig.extend_from_slice(&[0u8; 32]);
    p.authority.signature = sig;
    let mut out = Vec::new();
    p.encode(&mut out).unwrap();
    let res = Biscuit::from(&out, id);
    assert!(res.is_err(), "verify_strict must reject the small-order forgery");
}

#[test]
fn strict_non_canonical_key_encoding_accepted_at_parse() {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    // p = 2^255 - 19, little endian: ed ff .. ff 7f. Encodings y + p for small y are
    // non-canonical. Find one that decodes to a point that is not of small order.
    let mut found = None;
    for y in 2u8..=18 {
        for sign in [0u8, 0x80] {
            let mut b = [0xffu8; 32];
            b[0] = 0xed + y;
            b[31] = 0x7f | sign;
            if let Some(pt) = CompressedEdwardsY(b).decompress() {
                if !pt.is_small_order() && pt.compress().to_bytes() != b {
                    found = Some(b);
                }
            }
        }
    }
    let b = found.expect("a non-canonical, non-small-order encoding exists");
    let k = PublicKey::from_bytes(&b, Algorithm::Ed25519);
    assert!(k.is_ok(), "biscuit accepts a non-canonical key encoding");
    assert_eq!(k.unwrap().to_bytes(), b.to_vec(), "kept as given: one point, two keys");
}

#[test]
fn algorithm_agility_p256_block_verifies_and_our_profile_refuses() {
    let root = KeyPair::new();
    let p256 = KeyPair::new_with_algorithm(Algorithm::Secp256r1);
    let t = base(&root)
        .append_with_keypair(&p256, BlockBuilder::new())
        .unwrap();
    let t = t.append(BlockBuilder::new()).unwrap();
    // Biscuit itself accepts the mixed token.
    assert!(Biscuit::from(bytes(&t), root.public()).is_ok());
    // Our wrapper refuses non-Ed25519 keys.
    let r = req("agent-1", "files:/alice/a", "read");
    assert_eq!(
        decide(&bytes(&t), &anchor(&root), &r, &Trusted::default()),
        Err(Refusal::NotEd25519)
    );
}

#[test]
fn p256_high_s_changes_revocation_id_of_last_block() {
    use p256::ecdsa::Signature;
    let root = KeyPair::new();
    let p256k = KeyPair::new_with_algorithm(Algorithm::Secp256r1);
    let t = base(&root).append_with_keypair(&p256k, BlockBuilder::new()).unwrap();
    let t = t.append(BlockBuilder::new()).unwrap(); // block 2 signed by the P-256 key
    let before = t.revocation_identifiers();
    let mut p = schema::Biscuit::decode(bytes(&t).as_slice()).unwrap();
    let last = p.blocks.last_mut().unwrap();
    let sig = Signature::from_der(&last.signature).unwrap();
    let (r, s) = sig.split_scalars();
    let neg_s: p256::Scalar = -*s;
    let r_s: p256::Scalar = *r;
    let flipped = Signature::from_scalars(r_s.to_bytes(), neg_s.to_bytes()).unwrap();
    last.signature = flipped.to_der().as_bytes().to_vec();
    let mut out = Vec::new();
    p.encode(&mut out).unwrap();
    // FINDING: the mauled token still verifies (p256 verify does not enforce low-S and
    // nothing after the last block covers its signature) ...
    let m = Biscuit::from(&out, root.public()).expect("high-S P-256 signature accepted");
    let after = m.revocation_identifiers();
    // ... and the same block now has a different revocation id: revoking the original id
    // does not revoke the mauled token. Our Ed25519-only precheck closes this.
    assert_ne!(before[2], after[2], "same block, new revocation id");
    let mut tr = Trusted::default();
    tr.revoked.insert(before[2].clone());
    let r = req("agent-1", "files:/alice/a", "read");
    assert_eq!(decide(&out, &anchor(&root), &r, &tr), Err(Refusal::NotEd25519));
}

// ---------- (7) encoding: protobuf, not canonical ----------

#[test]
fn encoding_round_trip_is_stable_but_not_canonical_by_spec() {
    let root = KeyPair::new();
    let t = base(&root);
    let b1 = bytes(&t);
    let t2 = Biscuit::from(&b1, root.public()).unwrap();
    assert_eq!(b1, bytes(&t2), "re-serialization of a parsed token is byte identical here");
    // Two tokens with identical Datalog differ (fresh next keys): no content addressing.
    let t3 = base(&root);
    assert_ne!(t.revocation_identifiers(), t3.revocation_identifiers());
    let _ = HashMap::<u8, u8>::new();
}
