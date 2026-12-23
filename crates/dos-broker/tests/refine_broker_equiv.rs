//! Refinement of the broker into a pure decision core (`src/pure.rs`) plus I/O: the core
//! decides exactly what the code before the split (e1b0a58) decided. The pre-split decision
//! logic is copied verbatim below (only its identity type is a tuple) and compared with the
//! core on generated inputs. End-to-end behaviour is covered by the unchanged suites
//! (cee_unknown_effect, cee_control_plane, rt_cee_fix1_control_spelling, ...).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_broker::pure::{self, Disposition, FileId, Verdict};
use proptest::prelude::*;
use std::collections::BTreeSet;

// ---- Pre-split logic (e1b0a58 control.rs `Chain::within` / `Chain::overlaps`) ----------

type Id = (u64, u64);

fn legacy_head(c: &[Id]) -> Option<Id> {
    c.first().copied()
}

/// `b` is `a` or lies beneath it.
fn legacy_within(b: &[Id], a: &[Id]) -> bool {
    legacy_head(a).is_some_and(|h| b.contains(&h))
}

fn legacy_overlaps(x: &[Id], y: &[Id]) -> bool {
    legacy_within(x, y) || legacy_within(y, x)
}

// ---- Pre-split logic (e1b0a58 route.rs `Connectors::new` duplicate check and `route`) --

/// `None`: construction refused (a tool declared twice).
fn legacy_new(manifests: &[BTreeSet<String>]) -> Option<()> {
    let mut seen = BTreeSet::new();
    for m in manifests {
        for t in m {
            if !seen.insert(t.as_str()) {
                return None;
            }
        }
    }
    Some(())
}

/// `Some(i)`: run by connector `i`; `None`: DEFER.
fn legacy_route(manifests: &[BTreeSet<String>], tool: &str) -> Option<usize> {
    manifests.iter().position(|m| m.contains(tool))
}

// ---- The core, driven the way route.rs drives it ----------------------------------------

fn hits(manifests: &[BTreeSet<String>], tool: &str) -> Vec<usize> {
    manifests
        .iter()
        .enumerate()
        .filter(|(_, m)| m.contains(tool))
        .map(|(i, _)| i)
        .collect()
}

fn core_new(manifests: &[BTreeSet<String>]) -> Option<()> {
    for m in manifests {
        for t in m {
            if matches!(pure::route(&hits(manifests, t)), Disposition::Refuse) {
                return None;
            }
        }
    }
    Some(())
}

fn core_route(manifests: &[BTreeSet<String>], tool: &str) -> Option<usize> {
    match pure::route(&hits(manifests, tool)) {
        Disposition::Run(i) => Some(i),
        Disposition::Defer | Disposition::Refuse | Disposition::Forward => None,
    }
}

fn ids(c: &[Id]) -> Vec<FileId> {
    c.iter().map(|&(vol, idx)| FileId { vol, idx }).collect()
}

fn id() -> impl Strategy<Value = Id> {
    // A small alphabet so that equal identities (overlaps) are common.
    (0u64..2, 0u64..5)
}

fn chain() -> impl Strategy<Value = Vec<Id>> {
    // The I/O layer never builds an empty chain (a directory is its own first ancestor).
    prop::collection::vec(id(), 1..6)
}

fn manifests() -> impl Strategy<Value = Vec<BTreeSet<String>>> {
    let tool = prop::sample::select(vec!["read", "write", "list", "fetch", "post"]);
    prop::collection::vec(
        prop::collection::btree_set(tool.prop_map(str::to_owned), 0..4),
        0..4,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn guard_is_the_pre_split_overlap_decision(root in chain(), home in chain()) {
        let allow = matches!(pure::guard(&ids(&root), &ids(&home)), Verdict::Allow);
        prop_assert_eq!(allow, !legacy_overlaps(&root, &home));
    }

    #[test]
    fn routing_is_the_pre_split_decision(
        ms in manifests(),
        tool in prop::sample::select(vec!["read", "write", "list", "fetch", "post", "shell"]),
    ) {
        let built = legacy_new(&ms);
        prop_assert_eq!(core_new(&ms), built);
        if built.is_some() {
            prop_assert_eq!(core_route(&ms, tool), legacy_route(&ms, tool));
        }
    }
}

/// Where the core is stricter than the code it replaced: an empty chain (identity unknown)
/// refuses. The pre-split code never built one, so behaviour on reachable inputs is equal.
#[test]
fn empty_chain_refuses() {
    let a = [FileId { vol: 1, idx: 1 }];
    assert!(matches!(pure::guard(&[], &a), Verdict::Refuse));
    assert!(matches!(pure::guard(&a, &[]), Verdict::Refuse));
    assert!(!legacy_overlaps(&[], &[(1, 1)]));
}

/// A duplicate that construction refuses would also never run at routing time.
#[test]
fn duplicate_routes_to_refuse_and_unknown_to_defer() {
    assert!(matches!(pure::route(&[]), Disposition::Defer));
    assert!(matches!(pure::route(&[0, 1]), Disposition::Refuse));
    assert!(matches!(pure::route(&[2]), Disposition::Run(2)));
}
