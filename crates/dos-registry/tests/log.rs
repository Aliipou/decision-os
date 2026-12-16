//! Replication and anchoring: loss, rollback, tamper and partial writes are DENY.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_audit::{Anchor, FileAnchor};
use dos_core::sign::SigningKey;
use dos_core::verdict::Verdict;
use dos_registry::record::{Kind, l, s};
use dos_registry::{
    Access, AnchoredRegistry, Ctx, FileReplica, LoadError, LoadPolicy, MemReplica, Reason, Replica,
    SubmitError,
};

fn reg_rec(i: u8) -> dos_registry::Record {
    rec(
        Kind::RegisterPerson,
        0,
        vec![
            ("person", s(&kid(i))),
            ("key", s(&pk(i).verifying_key().to_hex())),
        ],
        &[&pk(i), &ak(1), &ak(2)],
    )
}

fn acq(o: &str, who: u8, wit: u8, nonce: u64) -> dos_registry::Record {
    rec(
        Kind::Acquire,
        nonce,
        vec![
            ("object", s(o)),
            ("claimant", s(&kid(who))),
            ("basis", s("first_possession")),
            ("evidence", s(&"ab".repeat(32))),
            ("witnesses", l(&[kid(wit)])),
        ],
        &[&pk(who), &pk(wit)],
    )
}

/// Builds a registry where person 1 owns `f`, on two replicas and two anchors.
fn build<'a>(r: &[&'a MemReplica], a: &[&'a MemAnchor]) -> (AnchoredRegistry<'a>, LoadPolicy) {
    let reps: Vec<&dyn Replica> = r.iter().map(|x| *x as &dyn Replica).collect();
    let anc: Vec<&dyn Anchor> = a.iter().map(|x| *x as &dyn Anchor).collect();
    let (mut ar, gh) = AnchoredRegistry::create(&genesis(), reps, anc, T0).unwrap();
    ar.submit(&reg_rec(1), T0, &Ctx::default()).unwrap();
    ar.submit(&reg_rec(2), T0, &Ctx::default()).unwrap();
    ar.submit(&acq("f", 1, 2, 0), T0, &Ctx::default()).unwrap();
    (
        ar,
        LoadPolicy {
            genesis_hash: gh,
            min_intact_replicas: 2,
        },
    )
}

fn reopen<'a>(r: &[&'a MemReplica], a: &[&'a MemAnchor], p: &LoadPolicy) -> AnchoredRegistry<'a> {
    let reps: Vec<&dyn Replica> = r.iter().map(|x| *x as &dyn Replica).collect();
    let anc: Vec<&dyn Anchor> = a.iter().map(|x| *x as &dyn Anchor).collect();
    AnchoredRegistry::open(reps, anc, p)
}

fn denies(ar: &AnchoredRegistry<'_>) {
    let d = ar.decide("f", &kid(1), Access::Use, LATER);
    assert_eq!(
        (d.verdict, d.reason),
        (Verdict::Deny, Reason::RegistryUnverifiable)
    );
    assert_eq!(
        ar.decide("water:w", &kid(1), Access::Use, LATER).verdict,
        Verdict::Deny
    );
}

#[test]
fn reload_reproduces_the_state() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    let again = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(again.load_error(), None);
    assert_eq!(again.registry(), ar.registry());
    assert_eq!(
        again.decide("f", &kid(1), Access::Exclusive, LATER).verdict,
        Verdict::Allow
    );
}

#[test]
fn losing_the_anchors_is_deny_not_empty() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (_ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    let (e1, e2) = (MemAnchor::default(), MemAnchor::default());
    let ar = reopen(&[&r1, &r2], &[&e1, &e2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::NoAnchoredHead));
    denies(&ar);
    let ar = reopen(&[&r1, &r2], &[], &p);
    assert_eq!(ar.load_error(), Some(LoadError::NoAnchors));
    denies(&ar);
    *a1.fail_latest.lock().unwrap() = true;
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::AnchorUnavailable));
    denies(&ar);
}

#[test]
fn losing_or_truncating_replicas_is_deny() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (_ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    let full = r1.lines();
    // deleting the last entry (the acquisition) on one replica: only one intact left
    r2.set_lines(full[..full.len() - 1].to_vec());
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::InsufficientReplicas));
    denies(&ar);
    // ... on both: the anchor names a head nobody has
    r1.set_lines(full[..full.len() - 1].to_vec());
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::InsufficientReplicas));
    // wiped
    r1.set_lines(vec![]);
    r2.set_lines(vec![]);
    denies(&reopen(&[&r1, &r2], &[&a1, &a2], &p));
    // unavailable
    r1.set_lines(full.clone());
    r2.set_lines(full);
    r2.set_failing(true);
    denies(&reopen(&[&r1, &r2], &[&a1, &a2], &p));
}

#[test]
fn tampering_with_an_entry_is_deny() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (_ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    let mut lines = r1.lines();
    // rewrite the claimant in the acquisition, keeping the line well formed
    let last = String::from_utf8(lines.last().unwrap().clone()).unwrap();
    let forged = last.replace(&kid(1), &kid(2));
    *lines.last_mut().unwrap() = forged.into_bytes();
    r1.set_lines(lines.clone());
    r2.set_lines(lines);
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::InsufficientReplicas));
    denies(&ar);
}

#[test]
fn a_rewritten_chain_with_a_reanchored_head_still_fails_replay() {
    // An attacker who controls replicas AND anchors rewrites the acquisition and
    // recomputes every hash: the record's signatures no longer verify on replay.
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (_ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    let n1 = MemReplica::new();
    let n2 = MemReplica::new();
    let (b1, b2) = (MemAnchor::default(), MemAnchor::default());
    {
        let reps: Vec<&dyn Replica> = vec![&n1, &n2];
        let anc: Vec<&dyn Anchor> = vec![&b1, &b2];
        let (mut ar, _) = AnchoredRegistry::create(&genesis(), reps, anc, T0).unwrap();
        ar.submit(&reg_rec(1), T0, &Ctx::default()).unwrap();
        ar.submit(&reg_rec(2), T0, &Ctx::default()).unwrap();
    }
    // a record whose signatures are not over its body
    let mut forged = acq("f", 1, 2, 0);
    let good = acq("f", 2, 1, 0);
    forged.sigs = good.sigs.clone();
    {
        let reps: Vec<&dyn Replica> = vec![&n1, &n2];
        let anc: Vec<&dyn Anchor> = vec![&b1, &b2];
        let mut ar = AnchoredRegistry::open(reps, anc, &p);
        assert_eq!(ar.load_error(), None);
        assert_eq!(
            ar.submit(&forged, T0, &Ctx::default()),
            Err(SubmitError::Rejected(dos_registry::Reject::BadSignature))
        );
    }
    // splice it with correct hashes and re-anchor: replay refuses it
    let head = b1.latest().unwrap().unwrap();
    let (line, hash) =
        dos_registry::entry_line(head.seq + 1, T0, &head.entry_hash, &forged).unwrap();
    for r in [&n1, &n2] {
        let mut l = r.lines();
        l.push(line.clone());
        r.set_lines(l);
    }
    for a in [&b1, &b2] {
        a.publish(&dos_audit::Head {
            seq: head.seq + 1,
            entry_hash: hash.clone(),
        })
        .unwrap();
    }
    let ar = reopen(&[&n1, &n2], &[&b1, &b2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::Corrupt(head.seq + 1)));
    denies(&ar);
}

#[test]
fn anchor_rollback_and_conflict() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (_ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    // one anchor rolled back to an older head on the chain: the newest head wins
    let lines = r1.lines();
    let old = {
        let v = dos_core::canon::parse_strict(&lines[1]).unwrap();
        let dos_core::canon::Value::Object(m) = v else {
            panic!()
        };
        let h = m.iter().find(|(k, _)| k == "hash").unwrap();
        let dos_core::canon::Value::String(h) = &h.1 else {
            panic!()
        };
        h.clone()
    };
    *a2.head.lock().unwrap() = Some(dos_audit::Head {
        seq: 1,
        entry_hash: old,
    });
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), None);
    assert_eq!(ar.head().unwrap().seq, 3);
    // a head that is not on the chain
    *a2.head.lock().unwrap() = Some(dos_audit::Head {
        seq: 1,
        entry_hash: "11".repeat(32),
    });
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::AnchorConflict));
    denies(&ar);
}

#[test]
fn a_different_genesis_is_refused() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (_ar, mut p) = build(&[&r1, &r2], &[&a1, &a2]);
    p.genesis_hash = "22".repeat(32);
    let ar = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(ar.load_error(), Some(LoadError::GenesisMismatch));
    denies(&ar);
}

#[test]
fn a_failed_append_poisons_and_hides_the_new_state() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (mut ar, p) = build(&[&r1, &r2], &[&a1, &a2]);
    r2.set_failing(true);
    assert_eq!(
        ar.submit(&reg_rec(3), T0, &Ctx::default()),
        Err(SubmitError::Replica)
    );
    denies(&ar);
    assert_eq!(
        ar.submit(&reg_rec(4), T0, &Ctx::default()),
        Err(SubmitError::Poisoned)
    );
    // reload: r1 has an unanchored tail, r2 is down -> one intact needed of two: refused
    r2.set_failing(false);
    let again = reopen(&[&r1, &r2], &[&a1, &a2], &p);
    assert_eq!(again.load_error(), None);
    // the unanchored entry never took effect
    assert!(again.registry().unwrap().person(&kid(3)).is_none());
    // and the replica with the torn tail blocks appends until repaired
    let mut again = again;
    assert_eq!(
        again.submit(&reg_rec(5), T0, &Ctx::default()),
        Err(SubmitError::Poisoned)
    );
    // anchor failure poisons too
    let (q1, q2) = (MemReplica::new(), MemReplica::new());
    let (b1, b2) = (MemAnchor::default(), MemAnchor::default());
    let (mut ar, _) = build(&[&q1, &q2], &[&b1, &b2]);
    *b2.fail_publish.lock().unwrap() = true;
    assert_eq!(
        ar.submit(&reg_rec(3), T0, &Ctx::default()),
        Err(SubmitError::Anchor)
    );
    denies(&ar);
}

#[test]
fn a_rejected_record_changes_nothing_anywhere() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let (mut ar, _) = build(&[&r1, &r2], &[&a1, &a2]);
    let before = (r1.lines(), a1.head.lock().unwrap().clone());
    let bad = acq("water:w", 1, 2, 0);
    assert!(matches!(
        ar.submit(&bad, T0, &Ctx::default()),
        Err(SubmitError::Rejected(_))
    ));
    assert_eq!((r1.lines(), a1.head.lock().unwrap().clone()), before);
    assert!(ar.registry().is_some());
}

#[test]
fn create_refuses_over_an_existing_registry() {
    let (r1, r2) = (MemReplica::new(), MemReplica::new());
    let (a1, a2) = (MemAnchor::default(), MemAnchor::default());
    let _ = build(&[&r1, &r2], &[&a1, &a2]);
    let reps: Vec<&dyn Replica> = vec![&r1, &r2];
    let anc: Vec<&dyn Anchor> = vec![&a1, &a2];
    assert!(AnchoredRegistry::create(&genesis(), reps, anc, T0).is_err());
    let fresh = MemReplica::new();
    let reps: Vec<&dyn Replica> = vec![&fresh];
    let anc: Vec<&dyn Anchor> = vec![&a1];
    assert_eq!(
        AnchoredRegistry::create(&genesis(), reps, anc, T0).err(),
        Some(SubmitError::Anchor)
    );
}

#[test]
fn file_replica_and_signed_file_anchor_round_trip() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("dos-registry-file");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rep = FileReplica::new(dir.join("reg.jsonl"));
    let anc = FileAnchor::new(dir.join("head.json"), SigningKey::from_bytes(&[77; 32]));
    let gh = {
        let (mut ar, gh) = AnchoredRegistry::create(
            &genesis(),
            vec![&rep as &dyn Replica],
            vec![&anc as &dyn Anchor],
            T0,
        )
        .unwrap();
        ar.submit(&reg_rec(1), T0, &Ctx::default()).unwrap();
        ar.submit(&reg_rec(2), T0, &Ctx::default()).unwrap();
        ar.submit(&acq("f", 1, 2, 0), T0, &Ctx::default()).unwrap();
        gh
    };
    let p = LoadPolicy {
        genesis_hash: gh,
        min_intact_replicas: 1,
    };
    let ar = AnchoredRegistry::open(vec![&rep as &dyn Replica], vec![&anc as &dyn Anchor], &p);
    assert_eq!(ar.load_error(), None);
    assert_eq!(
        ar.decide("f", &kid(1), Access::Exclusive, LATER).verdict,
        Verdict::Allow
    );
    // a torn final line (crash mid-append)
    let path = dir.join("reg.jsonl");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"at_ms\":1");
    std::fs::write(&path, &bytes).unwrap();
    // is past the anchored head: the state is the anchored one, appends are refused
    let mut ar = AnchoredRegistry::open(vec![&rep as &dyn Replica], vec![&anc as &dyn Anchor], &p);
    assert_eq!(ar.load_error(), None);
    assert_eq!(
        ar.decide("f", &kid(1), Access::Exclusive, LATER).verdict,
        Verdict::Allow
    );
    assert_eq!(
        ar.submit(&reg_rec(3), T0, &Ctx::default()),
        Err(SubmitError::Poisoned)
    );
    // deleting the head file: lost, not empty
    std::fs::remove_file(dir.join("head.json")).unwrap();
    let ar = AnchoredRegistry::open(vec![&rep as &dyn Replica], vec![&anc as &dyn Anchor], &p);
    assert_eq!(ar.load_error(), Some(LoadError::NoAnchoredHead));
    let _ = std::fs::remove_dir_all(&dir);
}
