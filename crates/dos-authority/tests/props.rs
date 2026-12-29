//! Property tests (proptest). U-ATTEN: no child ever widens rights, scope, expiry or
//! lowers epoch; the verifier accepts a link exactly when it narrows. U-CORE: decoding
//! and verifying arbitrary or mutated bytes never panics, and a mutated chain never
//! verifies as something other than the original.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::{
    Right, RightSet, SignedCapability, chain_to_jcs, covers, parse_chain, resource_is_valid,
};
use dos_authority::mint::{delegate, issue_root};
use dos_authority::{AuthorityError as E, verify_chain};
use proptest::prelude::*;

/// Resource items from a small alphabet so that coverage relations actually occur.
fn resource() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*".to_string()),
        Just("tool:*".to_string()),
        Just("tool:a".to_string()),
        Just("tool:a*".to_string()),
        Just("tool:ab".to_string()),
        Just("tool:b".to_string()),
        Just("file:*".to_string()),
        Just("file:x".to_string()),
        "[a-c:*]{1,5}",
    ]
}

fn resources() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(resource(), 1..6)
}

fn rightset() -> impl Strategy<Value = RightSet> {
    any::<u8>().prop_map(RightSet::from_bits)
}

fn canonical(mut v: Vec<String>) -> Vec<String> {
    v.retain(|r| resource_is_valid(r));
    v.sort();
    v.dedup();
    v
}

fn subset_of(child: &[String], parent: &[String]) -> bool {
    child.iter().all(|c| parent.iter().any(|p| covers(p, c)))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    /// Minting never widens, and every minted chain verifies.
    #[test]
    fn delegate_never_widens_and_verifies(
        p_res in resources(), p_rights in rightset(), p_exp in (NOW + 1)..FAR, p_epoch in 0u64..5,
        c_res in resources(), c_rights in rightset(), c_exp in 0i64..(2 * FAR), c_epoch in 0u64..5,
    ) {
        let p_res = canonical(p_res);
        prop_assume!(!p_res.is_empty());
        let p_rights = p_rights.with(Right::Delegate);
        let a = key(1);
        let parent = issue_root(&root(), &dos_authority::Grant {
            subject: kid_of(&a), resources: p_res.clone(), rights: p_rights,
            not_before_ms: 0, expires_at_ms: p_exp, epoch: p_epoch, remaining: 255,
        }).unwrap();
        let req = dos_authority::Grant {
            subject: "agent:c".into(), resources: c_res, rights: c_rights,
            not_before_ms: 0, expires_at_ms: c_exp, epoch: c_epoch, remaining: 255,
        };
        match delegate(&parent, &a, &req, NOW) {
            Ok(child) => {
                let c = child.capability();
                prop_assert!(c.rights().is_subset(p_rights));
                prop_assert!(subset_of(c.resources(), &p_res));
                prop_assert!(c.expires_at_ms() <= p_exp);
                prop_assert!(c.epoch() >= p_epoch);
                prop_assert!(verify(&[parent, child]).is_ok());
            }
            Err(e) => prop_assert!(matches!(
                e,
                E::EmptyAfterAttenuation | E::WouldMintExpired | E::BadValue
            ), "{e:?}"),
        }
    }

    /// The verifier accepts a correctly signed child exactly when it narrows.
    #[test]
    fn verifier_accepts_iff_child_narrows(
        p_res in resources(), p_rights in rightset(), p_exp in (NOW + 1)..FAR, p_epoch in 0u64..5,
        c_res in resources(), c_rights in rightset(), c_exp in (NOW + 1)..(2 * FAR), c_epoch in 0u64..5,
    ) {
        let p_res = canonical(p_res);
        let c_res = canonical(c_res);
        prop_assume!(!p_res.is_empty() && !c_res.is_empty() && !c_rights.is_empty());
        let p_rights = p_rights.with(Right::Delegate);
        let a = key(1);
        let parent = issue_root(&root(), &dos_authority::Grant {
            subject: kid_of(&a), resources: p_res.clone(), rights: p_rights,
            not_before_ms: 0, expires_at_ms: p_exp, epoch: p_epoch, remaining: 255,
        }).unwrap();
        let rights_list: Vec<Right> = c_rights.iter().collect();
        let res_ref: Vec<&str> = c_res.iter().map(String::as_str).collect();
        let child = forge(&a, "agent:c", &res_ref, &rights_list, c_exp, c_epoch, Some(&parent));
        let narrows = c_rights.is_subset(p_rights)
            && subset_of(&c_res, &p_res)
            && c_exp <= p_exp
            && c_epoch >= p_epoch;
        let got = verify(&[parent, child]);
        prop_assert_eq!(got.is_ok(), narrows, "{:?}", got);
    }

    /// E16: with rights, scope and epoch held fixed, the verifier accepts a correctly signed
    /// child exactly when its interval lies inside the parent's, the parent has budget and
    /// the child's budget is below it, and both links are live at `now`.
    #[test]
    fn verifier_accepts_iff_interval_and_depth_narrow(
        p_nb in 0i64..2_000_000, p_exp in 0i64..3_000_000, p_rem in 0u8..4,
        c_nb in 0i64..2_000_000, c_exp in 0i64..3_000_000, c_rem in 0u8..5,
    ) {
        let a = key(1);
        let parent = issue_root(
            &root(),
            &grant_full(&kid_of(&a), &["tool:*"], &DX, p_nb, p_exp, 1, p_rem),
        ).unwrap();
        let child = forge_full(&a, "agent:c", &["tool:a"], &X, c_nb, c_exp, 1, c_rem, Some(&parent));
        let narrows = c_nb >= p_nb && c_exp <= p_exp && p_rem >= 1 && c_rem < p_rem;
        let live = p_nb <= NOW && NOW < p_exp && c_nb <= NOW && NOW < c_exp;
        let got = verify(&[parent, child]);
        prop_assert_eq!(got.is_ok(), narrows && live, "{:?}", got);
    }

    /// E16 minting: `delegate` never starts a child before its parent, always lowers the
    /// budget, refuses an exhausted parent, and what it mints verifies once live.
    #[test]
    fn delegate_never_widens_interval_or_depth(
        p_nb in 0i64..=NOW, p_rem in 0u8..4, c_nb in 0i64..2_000_000, c_rem in any::<u8>(),
    ) {
        let a = key(1);
        let parent = issue_root(
            &root(),
            &grant_full(&kid_of(&a), &["tool:*"], &DX, p_nb, FAR, 1, p_rem),
        ).unwrap();
        let req = grant_full("agent:c", &["tool:a"], &X, c_nb, FAR, 1, c_rem);
        match delegate(&parent, &a, &req, NOW) {
            Ok(child) => {
                let c = child.capability();
                prop_assert!(c.not_before_ms() >= p_nb);
                prop_assert!(c.not_before_ms() >= c_nb);
                prop_assert!(c.remaining() < p_rem);
                prop_assert!(c.remaining() <= c_rem);
                let live = c.not_before_ms() <= NOW;
                let got = verify(&[parent, child]);
                prop_assert_eq!(got.is_ok(), live, "{:?}", got);
            }
            Err(e) => prop_assert!(p_rem == 0 && e == E::DepthExhausted, "{e:?}"),
        }
    }

    /// Transitivity along a chain: whatever verifies, the leaf is within the root.
    #[test]
    fn verified_leaf_is_within_root(
        hops in prop::collection::vec((resources(), rightset(), 0i64..FAR, 0u64..4), 1..6),
    ) {
        let mut chain = vec![issue_root(&root(), &grant(&kid_of(&key(1)), &["tool:*", "file:*"], &Right::ALL, FAR, 0)).unwrap()];
        for (i, (res, rs, exp, ep)) in hops.into_iter().enumerate() {
            let holder = key(i as u8 + 1);
            let next = kid_of(&key(i as u8 + 2));
            let g = dos_authority::Grant { subject: next, resources: res, rights: rs.with(Right::Delegate), not_before_ms: 0, expires_at_ms: exp, epoch: ep, remaining: 255 };
            match delegate(chain.last().unwrap(), &holder, &g, NOW) {
                Ok(l) => chain.push(l),
                Err(_) => break,
            }
        }
        let v = verify(&chain).unwrap();
        let root_cap = chain[0].capability();
        prop_assert!(v.leaf().rights().is_subset(root_cap.rights()));
        prop_assert!(subset_of(v.leaf().resources(), root_cap.resources()));
        prop_assert!(v.leaf().expires_at_ms() <= root_cap.expires_at_ms());
        for w in chain.windows(2) {
            prop_assert!(w[1].capability().epoch() >= w[0].capability().epoch());
            // E16: intervals nest and the budget strictly decreases along the chain.
            prop_assert!(w[1].capability().not_before_ms() >= w[0].capability().not_before_ms());
            prop_assert!(w[1].capability().remaining() < w[0].capability().remaining());
        }
    }

    /// Coverage is transitive (the property leaf-only checking relies on).
    #[test]
    fn covers_is_transitive(a in resource(), b in resource(), c in resource()) {
        prop_assume!(resource_is_valid(&a) && resource_is_valid(&b) && resource_is_valid(&c));
        if covers(&a, &b) && covers(&b, &c) {
            prop_assert!(covers(&a, &c));
        }
        prop_assert!(covers(&a, &a));
    }

    /// Arbitrary bytes never panic in any decoder.
    #[test]
    fn random_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_chain(&bytes);
        let _ = SignedCapability::parse(&bytes);
        let _ = dos_authority::revocation::SignedRevocation::parse(&bytes);
    }

    /// A mutated encoding of a valid chain never panics and never verifies as anything
    /// but the original chain.
    #[test]
    fn mutated_chain_never_verifies_as_something_else(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let chain = chain3();
        let original = chain_to_jcs(&chain).unwrap();
        let mut bytes = original.clone();
        for (i, b) in edits {
            let at = i.index(bytes.len());
            bytes[at] = b;
        }
        if let Ok(parsed) = parse_chain(&bytes) {
            let k = Keys::trusting(&[&root()]);
            if verify_chain(&parsed, &k, &Revs::clean(), NOW).is_ok() {
                prop_assert_eq!(chain_to_jcs(&parsed).unwrap(), original);
            }
        }
    }
}
