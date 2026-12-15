//! Properties of resolution: closed world, order independence, no silent conflict
//! resolution, soundness of every `Ok` answer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::covers;
use dos_ownership::{EpochFloors, OwnerRecord, OwnershipError as E, Registry, specificity};
use proptest::prelude::*;

/// Patterns and resources over a tiny alphabet so overlaps are frequent.
fn pattern() -> impl Strategy<Value = String> {
    ("[ab]{0,3}", any::<bool>()).prop_map(|(s, star)| {
        if star || s.is_empty() {
            format!("{s}*")
        } else {
            s
        }
    })
}

fn resource() -> impl Strategy<Value = String> {
    "[ab]{1,4}"
}

/// A human self-title with a random owner (1..=4), window and epoch.
fn record() -> impl Strategy<Value = OwnerRecord> {
    (pattern(), 1u8..=4, 0i64..3, 0i64..3, 0u64..3).prop_map(|(p, o, nb, len, epoch)| {
        let mut r = title(&p, o);
        r.not_before_ms = NOW - 1 + nb;
        r.expires_at_ms = r.not_before_ms + 1 + len;
        r.epoch = epoch;
        r
    })
}

fn floors() -> impl Strategy<Value = EpochFloors> {
    proptest::collection::vec(0u64..3, 4).prop_map(|v| {
        let mut f = EpochFloors::default();
        for (i, e) in v.into_iter().enumerate() {
            f.set(&human(u8::try_from(i).unwrap() + 1), e);
        }
        f
    })
}

fn live(r: &OwnerRecord, f: &EpochFloors) -> bool {
    r.not_before_ms <= NOW && NOW < r.expires_at_ms && r.epoch >= f.min_epoch(&r.signer)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Removing all records leaves no owner for every resource.
    #[test]
    fn empty_registry_owns_nothing(r in resource(), f in floors()) {
        let reg = Registry::empty();
        prop_assert_eq!(reg.owner_of(&r, NOW, &f), Err(E::NoOwner));
        prop_assert_eq!(reg.root_owner_of(&r, NOW, &f), Err(E::NoOwner));
        let reg2 = registry(vec![]);
        prop_assert_eq!(reg2.owner_of(&r, NOW, &f), Err(E::NoOwner));
    }

    /// Any permutation of the same records gives the same answer.
    #[test]
    fn order_independent(
        recs in proptest::collection::vec(record(), 0..8),
        perm in any::<prop::sample::Index>(),
        seed in any::<u64>(),
        r in resource(),
        f in floors(),
    ) {
        let a = registry(recs.clone());
        let mut shuffled = recs.clone();
        // Deterministic shuffle from the seed (Fisher-Yates with an LCG).
        let mut s = seed | 1;
        for i in (1..shuffled.len()).rev() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let j = usize::try_from(s >> 33).unwrap() % (i + 1);
            shuffled.swap(i, j);
        }
        if !shuffled.is_empty() {
            let k = perm.index(shuffled.len());
            shuffled.rotate_left(k);
        }
        let b = registry(shuffled);
        prop_assert_eq!(a.owner_of(&r, NOW, &f), b.owner_of(&r, NOW, &f));
        prop_assert_eq!(a.root_owner_of(&r, NOW, &f), b.root_owner_of(&r, NOW, &f));
    }

    /// Adding a record never makes a conflicting lookup succeed silently: it succeeds only
    /// because the new record is live, covers the resource, is strictly more specific than
    /// every conflicting record, and the answer is the new record's owner.
    #[test]
    fn adding_never_silently_resolves_conflict(
        recs in proptest::collection::vec(record(), 0..8),
        extra in record(),
        r in resource(),
        f in floors(),
    ) {
        let before = registry(recs.clone()).owner_of(&r, NOW, &f);
        let mut more = recs.clone();
        more.push(extra.clone());
        let after = registry(more).owner_of(&r, NOW, &f);
        if before == Err(E::Conflict) {
            if let Ok(rec) = after {
                prop_assert!(live(&extra, &f));
                prop_assert!(covers(&extra.resource, &r));
                let new_level = specificity(&extra.resource, &r).unwrap();
                for old in recs.iter().filter(|o| live(o, &f) && covers(&o.resource, &r)) {
                    prop_assert!(specificity(&old.resource, &r).unwrap() < new_level);
                }
                prop_assert_eq!(rec.owner, extra.owner);
            }
        }
    }

    /// Adding a record to a conflict at the same or lower specificity keeps the conflict.
    #[test]
    fn conflict_stays_unless_more_specific(
        recs in proptest::collection::vec(record(), 0..8),
        extra in record(),
        r in resource(),
        f in floors(),
    ) {
        let before = registry(recs.clone()).owner_of(&r, NOW, &f);
        let mut more = recs.clone();
        more.push(extra.clone());
        let after = registry(more).owner_of(&r, NOW, &f);
        let top_old = recs
            .iter()
            .filter(|o| live(o, &f) && covers(&o.resource, &r))
            .filter_map(|o| specificity(&o.resource, &r))
            .max();
        let extra_level = specificity(&extra.resource, &r);
        let not_higher = match (extra_level, top_old) {
            (Some(e), Some(t)) => e <= t,
            (None, _) => true,
            (Some(_), None) => false,
        };
        if before == Err(E::Conflict) && (not_higher || !live(&extra, &f)) {
            prop_assert_eq!(after, Err(E::Conflict));
        }
    }

    /// Every Ok answer is a live record that covers the resource, and no live covering
    /// record is more specific; every NoOwner answer has no live covering record.
    #[test]
    fn sound(
        recs in proptest::collection::vec(record(), 0..8),
        r in resource(),
        f in floors(),
    ) {
        let reg = registry(recs.clone());
        let covering: Vec<&OwnerRecord> = recs
            .iter()
            .filter(|o| live(o, &f) && covers(&o.resource, &r))
            .collect();
        match reg.owner_of(&r, NOW, &f) {
            Ok(rec) => {
                prop_assert!(live(&rec, &f));
                prop_assert!(covers(&rec.resource, &r));
                let lvl = specificity(&rec.resource, &r).unwrap();
                for o in &covering {
                    let ol = specificity(&o.resource, &r).unwrap();
                    prop_assert!(ol <= lvl);
                    if ol == lvl {
                        prop_assert_eq!(&o.owner, &rec.owner);
                    }
                }
            }
            Err(E::NoOwner) => prop_assert!(covering.is_empty()),
            Err(E::Conflict) => {
                let top = covering
                    .iter()
                    .filter_map(|o| specificity(&o.resource, &r))
                    .max()
                    .unwrap();
                let mut owners: Vec<&String> = covering
                    .iter()
                    .filter(|o| specificity(&o.resource, &r) == Some(top))
                    .map(|o| &o.owner)
                    .collect();
                owners.sort();
                owners.dedup();
                prop_assert!(owners.len() > 1);
            }
            Err(e) => prop_assert!(false, "unexpected {:?}", e),
        }
    }
}
