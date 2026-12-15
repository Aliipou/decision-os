//! Resolution: closed world, most specific wins, conflicts refuse, liveness, look-through.
//! One test per row of the failure table in `design/ownership.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::OwnerKind;
use dos_ownership::{EpochFloors, OwnershipError as E, Registry};

fn owner(reg: &Registry, r: &str) -> Result<String, E> {
    reg.owner_of(r, NOW, &no_floor()).map(|rec| rec.owner)
}

fn root(reg: &Registry, r: &str) -> Result<String, E> {
    reg.root_owner_of(r, NOW, &no_floor()).map(|rec| rec.owner)
}

// ---- closed world ----

#[test]
fn empty_registry_has_no_owner() {
    let reg = Registry::empty();
    assert_eq!(owner(&reg, "file:/a"), Err(E::NoOwner));
    assert_eq!(root(&reg, "file:/a"), Err(E::NoOwner));
}

#[test]
fn uncovered_resource_has_no_owner_never_a_default() {
    let reg = registry(vec![title("file:/home/*", 1)]);
    assert_eq!(owner(&reg, "file:/etc/passwd"), Err(E::NoOwner));
    assert_eq!(owner(&reg, "file:/home"), Err(E::NoOwner));
}

#[test]
fn star_is_an_owner_only_when_signed() {
    let reg = registry(vec![title("*", 2)]);
    assert_eq!(owner(&reg, "anything"), Ok(human(2)));
}

#[test]
fn query_must_be_a_concrete_resource() {
    let reg = registry(vec![title("*", 1)]);
    assert_eq!(owner(&reg, ""), Err(E::InvalidResource));
    assert_eq!(owner(&reg, "file:/a*"), Err(E::InvalidResource));
    assert_eq!(owner(&reg, "*"), Err(E::InvalidResource));
    assert_eq!(owner(&reg, &"x".repeat(257)), Err(E::InvalidResource));
}

// ---- specificity ----

#[test]
fn exact_beats_prefix() {
    let reg = registry(vec![title("file:/a/*", 1), title("file:/a/b", 2)]);
    assert_eq!(owner(&reg, "file:/a/b"), Ok(human(2)));
    assert_eq!(owner(&reg, "file:/a/c"), Ok(human(1)));
}

#[test]
fn longer_prefix_beats_shorter() {
    let reg = registry(vec![
        title("*", 1),
        title("file:*", 2),
        title("file:/home/*", 3),
    ]);
    assert_eq!(owner(&reg, "file:/home/x"), Ok(human(3)));
    assert_eq!(owner(&reg, "file:/etc"), Ok(human(2)));
    assert_eq!(owner(&reg, "db:x"), Ok(human(1)));
}

#[test]
fn equal_specificity_different_owners_conflict() {
    let reg = registry(vec![title("file:/a/*", 1), title("file:/a/*", 2)]);
    assert_eq!(owner(&reg, "file:/a/x"), Err(E::Conflict));
    assert_eq!(root(&reg, "file:/a/x"), Err(E::Conflict));
}

#[test]
fn equal_exact_different_owners_conflict() {
    let reg = registry(vec![title("db:t", 1), title("db:t", 2), title("*", 3)]);
    assert_eq!(owner(&reg, "db:t"), Err(E::Conflict));
}

#[test]
fn conflict_is_not_resolved_by_a_less_specific_record() {
    let reg = registry(vec![
        title("*", 3),
        title("file:/a/*", 1),
        title("file:/a/*", 2),
    ]);
    assert_eq!(owner(&reg, "file:/a/x"), Err(E::Conflict));
}

#[test]
fn same_owner_tie_is_not_a_conflict() {
    let mut a = title("file:/a/*", 1);
    a.epoch = 1;
    let mut b = title("file:/a/*", 1);
    b.epoch = 2;
    let reg = registry(vec![a, b]);
    assert_eq!(owner(&reg, "file:/a/x"), Ok(human(1)));
}

#[test]
fn two_machines_of_one_human_at_equal_specificity_conflict() {
    // Both machines resolve to human 1, but the direct owners differ: still a conflict.
    // (One kid with two kinds cannot be admitted: see admit.rs kind checks.)
    let reg = registry(vec![
        machine_title("db:t", 1, 1),
        machine_title("db:t", 2, 1),
        title(&machine_resource(1), 1),
        title(&machine_resource(2), 1),
    ]);
    assert_eq!(owner(&reg, "db:t"), Err(E::Conflict));
}

// ---- liveness ----

#[test]
fn expired_record_is_ignored_and_general_one_decides() {
    let mut specific = title("file:/a/*", 2);
    specific.expires_at_ms = NOW;
    let reg = registry(vec![title("*", 1), specific]);
    assert_eq!(owner(&reg, "file:/a/x"), Ok(human(1)));
}

#[test]
fn not_yet_valid_record_is_ignored() {
    let mut r = title("file:/a/*", 2);
    r.not_before_ms = NOW + 1;
    let reg = registry(vec![r.clone()]);
    assert_eq!(owner(&reg, "file:/a/x"), Err(E::NoOwner));
    // Valid exactly at not_before (half-open window).
    assert_eq!(
        reg.owner_of("file:/a/x", NOW + 1, &no_floor()).map(|x| x.owner),
        Ok(human(2))
    );
}

#[test]
fn expired_record_does_not_create_a_conflict() {
    let mut dead = title("file:/a/*", 2);
    dead.expires_at_ms = NOW - 1;
    let reg = registry(vec![title("file:/a/*", 1), dead]);
    assert_eq!(owner(&reg, "file:/a/x"), Ok(human(1)));
}

#[test]
fn stale_epoch_is_ignored() {
    let reg = registry(vec![title("*", 1), title("file:*", 2)]);
    let mut floors = EpochFloors::default();
    floors.set(&human(2), 2);
    assert_eq!(
        reg.owner_of("file:x", NOW, &floors).map(|r| r.owner),
        Ok(human(1))
    );
    floors.set(&human(1), 5);
    assert_eq!(reg.owner_of("file:x", NOW, &floors), Err(E::NoOwner));
}

#[test]
fn epoch_floor_equal_to_record_epoch_is_live() {
    let reg = registry(vec![title("*", 1)]);
    let mut floors = EpochFloors::default();
    floors.set(&human(1), 1);
    assert!(reg.owner_of("x", NOW, &floors).is_ok());
}

// ---- look-through ----

#[test]
fn machine_resolves_to_its_human() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        title(&machine_resource(1), 4),
    ]);
    let direct = reg.owner_of("db:orders", NOW, &no_floor()).unwrap();
    assert_eq!(direct.owner, machine(1));
    assert_eq!(direct.kind, OwnerKind::Machine);
    let r = reg.root_owner_of("db:orders", NOW, &no_floor()).unwrap();
    assert_eq!(r.owner, human(4));
    assert_eq!(r.kind, OwnerKind::Human);
}

#[test]
fn two_step_machine_chain_resolves() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        machine_title(&machine_resource(1), 2, 4),
        title(&machine_resource(2), 4),
    ]);
    assert_eq!(root(&reg, "db:orders"), Ok(human(4)));
    assert_eq!(owner(&reg, "db:orders"), Ok(machine(1)));
}

#[test]
fn orphan_machine_refuses() {
    let reg = registry(vec![machine_title("db:orders", 1, 4)]);
    assert_eq!(owner(&reg, "db:orders"), Err(E::OrphanMachine));
    assert_eq!(root(&reg, "db:orders"), Err(E::OrphanMachine));
}

#[test]
fn machine_whose_owner_record_expired_is_orphan() {
    let mut m = title(&machine_resource(1), 4);
    m.expires_at_ms = NOW;
    let reg = registry(vec![machine_title("db:orders", 1, 4), m]);
    assert_eq!(root(&reg, "db:orders"), Err(E::OrphanMachine));
}

#[test]
fn self_owned_machine_is_a_cycle() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        machine_title(&machine_resource(1), 1, 4),
    ]);
    assert_eq!(root(&reg, "db:orders"), Err(E::Cycle));
}

#[test]
fn two_machine_cycle_refuses() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        machine_title(&machine_resource(1), 2, 4),
        machine_title(&machine_resource(2), 1, 4),
    ]);
    assert_eq!(root(&reg, "db:orders"), Err(E::Cycle));
    assert_eq!(owner(&reg, "db:orders"), Err(E::Cycle));
}

#[test]
fn machine_star_pattern_cycles_not_loops() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        machine_title("machine:*", 2, 4),
    ]);
    assert_eq!(root(&reg, "db:orders"), Err(E::Cycle));
}

#[test]
fn too_deep_chain_refuses() {
    // db:x -> m1 -> m2 -> ... -> m9 -> human 4: nine machine steps.
    let mut recs = vec![machine_title("db:x", 1, 4)];
    for m in 1..=8u8 {
        recs.push(machine_title(&machine_resource(m), m + 1, 4));
    }
    recs.push(title(&machine_resource(9), 4));
    let reg = registry(recs);
    assert_eq!(root(&reg, "db:x"), Err(E::TooDeep));
}

#[test]
fn chain_at_the_depth_bound_resolves() {
    // Eight machine steps: db:x -> m1 .. m8 -> human 4.
    let mut recs = vec![machine_title("db:x", 1, 4)];
    for m in 1..=7u8 {
        recs.push(machine_title(&machine_resource(m), m + 1, 4));
    }
    recs.push(title(&machine_resource(8), 4));
    let reg = registry(recs);
    assert_eq!(root(&reg, "db:x"), Ok(human(4)));
}

#[test]
fn machine_of_another_human_refuses() {
    // Human 4 says machine 1 holds db:orders, but machine 1 belongs to human 5.
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        title(&machine_resource(1), 5),
    ]);
    assert_eq!(root(&reg, "db:orders"), Err(E::LookThroughMismatch));
    assert_eq!(owner(&reg, "db:orders"), Err(E::LookThroughMismatch));
}

#[test]
fn intermediate_machine_signed_by_another_human_refuses() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        machine_title(&machine_resource(1), 2, 5),
        title(&machine_resource(2), 4),
    ]);
    assert_eq!(root(&reg, "db:orders"), Err(E::LookThroughMismatch));
}

#[test]
fn conflict_on_the_machine_resource_refuses() {
    let reg = registry(vec![
        machine_title("db:orders", 1, 4),
        title(&machine_resource(1), 4),
        title(&machine_resource(1), 5),
    ]);
    assert_eq!(root(&reg, "db:orders"), Err(E::Conflict));
}

#[test]
fn root_owner_is_always_human() {
    let reg = registry(vec![title("*", 1), title("file:*", 2)]);
    let r = reg.root_owner_of("file:x", NOW, &no_floor()).unwrap();
    assert_eq!(r.kind, OwnerKind::Human);
    assert_eq!(r.owner, human(2));
}

#[test]
fn error_codes_are_stable() {
    assert_eq!(E::NoOwner.code(), "no_owner");
    assert_eq!(E::Conflict.code(), "ownership_conflict");
    assert_eq!(E::OrphanMachine.code(), "orphan_machine");
    assert_eq!(E::Cycle.code(), "ownership_cycle");
}
