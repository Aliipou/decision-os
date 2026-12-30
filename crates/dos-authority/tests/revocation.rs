//! Workstream A (revocation, E41): holder-only revocation, cascade, attested
//! disqualification, append-only log, staleness bound. Design: `design/revocation.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_authority::cap::SignedCapability;
use dos_authority::mint::{delegate, issue_root};
use dos_authority::{
    Accepted, Attestors, AuthorityError as E, Determination, DisqualificationNotice, Entry,
    OwnerKind, Record, RevocationLog, SignedDisqualification, SignedRevocation, SignedRotation,
    TrustAnchor, TrustAnchors, verify_chain, verify_chain_live,
};
use dos_core::canon::{self, Value};
use dos_core::sign::SigningKey;
use dos_core::store::{
    RevocationFreshness, RevocationSource, StalenessBound, StoreError, fresh_enough,
};
use proptest::prelude::*;

struct Anchors;
impl TrustAnchors for Anchors {
    fn anchor(&self, kid: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        Ok((kid == kid_of(&root())).then(|| TrustAnchor {
            key: root().verifying_key().to_bytes(),
            domain: vec!["tool:*".to_string()],
            kind: OwnerKind::Human,
        }))
    }
}

fn keys() -> Keys {
    Keys::trusting(&[&root()])
}

fn notice(by: &SigningKey, target: &SignedCapability) -> SignedRevocation {
    SignedRevocation::issue(by, target.id(), NOW).unwrap()
}

fn holder(
    log: &mut RevocationLog,
    by: &SigningKey,
    chain: &[SignedCapability],
    i: usize,
) -> Result<Accepted, E> {
    log.revoke_holder(notice(by, &chain[i]), chain, &keys(), NOW)
}

fn live(chain: &[SignedCapability], log: &RevocationLog) -> Result<(), E> {
    verify_chain_live(chain, &Anchors, log, NOW).map(|_| ())
}

// ---- holder-only revocation ----

#[test]
fn root_anchor_may_revoke_every_link() {
    for i in 0..3 {
        let c = chain3();
        let mut log = RevocationLog::new();
        assert_eq!(holder(&mut log, &root(), &c, i), Ok(Accepted::Appended(1)));
        assert_eq!(live(&c, &log), Err(E::Revoked));
    }
}

#[test]
fn holder_of_an_ancestor_revokes_the_subtree() {
    // key(1) holds c0 and issued c1: it may revoke c1 and c2, never c0.
    let c = chain3();
    let mut log = RevocationLog::new();
    assert_eq!(holder(&mut log, &key(1), &c, 1), Ok(Accepted::Appended(1)));
    assert_eq!(live(&c, &log), Err(E::Revoked));
    assert_eq!(live(&c[..2], &log), Err(E::Revoked));
    assert_eq!(live(&c[..1], &log), Ok(()), "the ancestor stays valid");
    let mut log = RevocationLog::new();
    assert_eq!(holder(&mut log, &key(1), &c, 2), Ok(Accepted::Appended(1)));
    assert_eq!(holder(&mut log, &key(1), &c, 0), Err(E::RevokerNotAncestor));
}

#[test]
fn the_delegate_cannot_revoke_its_own_grant_or_anything_above() {
    // key(2) is the delegate of c1 (its subject) and the issuer of c2.
    let c = chain3();
    let mut log = RevocationLog::new();
    assert_eq!(holder(&mut log, &key(2), &c, 1), Err(E::RevokerNotAncestor));
    assert_eq!(holder(&mut log, &key(2), &c, 0), Err(E::RevokerNotAncestor));
    assert_eq!(holder(&mut log, &key(2), &c, 2), Ok(Accepted::Appended(1)));
    assert_eq!(log.epoch(), 1);
}

#[test]
fn a_bystander_or_operator_key_cannot_revoke() {
    let c = chain3();
    let mut log = RevocationLog::new();
    for i in 0..3 {
        assert_eq!(holder(&mut log, &key(9), &c, i), Err(E::RevokerNotAncestor));
    }
    assert_eq!(log.epoch(), 0);
    assert_eq!(live(&c, &log), Ok(()));
}

#[test]
fn a_notice_claiming_a_holder_kid_but_signed_by_another_key_is_refused() {
    let c = chain3();
    let forged = notice(&key(9), &c[1]);
    let mut v = canon::parse_strict(&forged.to_jcs().unwrap()).unwrap();
    let Value::Object(m) = &mut v else { panic!() };
    let Value::Object(n) = &mut m.iter_mut().find(|(k, _)| k == "notice").unwrap().1 else {
        panic!()
    };
    n.iter_mut().find(|(k, _)| k == "kid").unwrap().1 = Value::String(kid_of(&key(1)));
    let forged = SignedRevocation::parse(&canon::to_jcs(&v).unwrap()).unwrap();
    let mut log = RevocationLog::new();
    let r = log.revoke_holder(forged, &c, &keys(), NOW);
    assert!(
        matches!(r, Err(E::BadSignature) | Err(E::KidMismatch)),
        "{r:?}"
    );
    assert_eq!(log.epoch(), 0);
}

#[test]
fn target_must_be_in_the_presented_chain() {
    let c = chain3();
    let other = issue_root(&root(), &grant(&kid_of(&key(5)), &["tool:x"], &DX, FAR, 1)).unwrap();
    let mut log = RevocationLog::new();
    let r = log.revoke_holder(notice(&root(), &other), &c, &keys(), NOW);
    assert_eq!(r, Err(E::TargetNotInChain));
}

#[test]
fn revocation_needs_an_authentic_chain_under_a_trusted_root() {
    let c = chain3();
    let mut log = RevocationLog::new();
    let r = log.revoke_holder(notice(&key(1), &c[1]), &c, &Keys::none(), NOW);
    assert_eq!(r, Err(E::UntrustedRoot));
    let mut broken = c.clone();
    broken.swap(1, 2);
    let r = log.revoke_holder(notice(&key(1), &c[1]), &broken, &keys(), NOW);
    assert!(r.is_err());
    assert_eq!(log.epoch(), 0);
}

#[test]
fn an_expired_link_can_still_be_revoked() {
    let c = chain3();
    let mut log = RevocationLog::new();
    let r = log.revoke_holder(notice(&key(1), &c[1]), &c, &keys(), FAR + 1);
    assert_eq!(r, Ok(Accepted::Appended(1)));
}

#[test]
fn revocation_is_immediate_whatever_its_timestamp_says() {
    let c = chain3();
    let mut log = RevocationLog::new();
    let future = SignedRevocation::issue(&key(1), c[1].id(), FAR * 100).unwrap();
    log.revoke_holder(future, &c, &keys(), NOW).unwrap();
    assert_eq!(live(&c, &log), Err(E::Revoked));
    assert!(
        log.any_revoked(&[c[1].id().to_hex()], 0).unwrap(),
        "even asked at time 0"
    );
}

#[test]
fn a_repeat_appends_nothing_and_nothing_undoes_a_revocation() {
    let c = chain3();
    let mut log = RevocationLog::new();
    assert_eq!(holder(&mut log, &key(1), &c, 1), Ok(Accepted::Appended(1)));
    assert_eq!(
        holder(&mut log, &root(), &c, 1),
        Ok(Accepted::AlreadyInEffect(1))
    );
    // A reinstatement of every key cannot revive a holder revocation.
    let a = attestors();
    for k in [root(), key(1), key(2)] {
        let d = determination(Determination::Reinstate, &k, &[&att(1), &att(2)]);
        log.attest(d, &a).unwrap();
    }
    assert_eq!(live(&c, &log), Err(E::Revoked));
    assert!(log.is_revoked(&c[1].id().to_hex()));
}

#[test]
fn root_anchor_revocation_by_id() {
    let c = chain3();
    let mut log = RevocationLog::new();
    let n = SignedRevocation::issue(&root(), c[2].id(), NOW).unwrap();
    assert_eq!(
        log.revoke_anchor(n, &keys(), NOW),
        Ok(Accepted::Appended(1))
    );
    assert_eq!(live(&c, &log), Err(E::Revoked));
    let n = SignedRevocation::issue(&key(1), c[2].id(), NOW).unwrap();
    assert_eq!(log.revoke_anchor(n, &keys(), NOW), Err(E::UntrustedRoot));
}

// ---- cascade (property) ----

/// A linear chain of `len` links: root -> key(1) -> ... -> key(len).
fn chain_of(len: usize) -> Vec<SignedCapability> {
    let mut out =
        vec![issue_root(&root(), &grant(&kid_of(&key(1)), &["tool:*"], &DX, FAR, 1)).unwrap()];
    for i in 1..len {
        let issuer = key(i as u8);
        let next = delegate(
            out.last().unwrap(),
            &issuer,
            &grant(&kid_of(&key(i as u8 + 1)), &["tool:*"], &DX, FAR, 1),
            NOW,
        )
        .unwrap();
        out.push(next);
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Revoking link `t` (by any holder at or above it) refuses exactly the chains that
    /// contain it: every descendant, and no ancestor.
    #[test]
    fn cascade_is_exact(len in 1usize..6, t_seed in 0usize..6, s_seed in 0usize..6) {
        let c = chain_of(len);
        let t = t_seed % len;
        let s = s_seed % (t + 1);
        let signer = if s == 0 { root() } else { key(s as u8) };
        let mut log = RevocationLog::new();
        prop_assert_eq!(holder(&mut log, &signer, &c, t), Ok(Accepted::Appended(1)));
        for k in 1..=len {
            let r = live(&c[..k], &log);
            if k > t {
                prop_assert_eq!(r, Err(E::Revoked));
            } else {
                prop_assert_eq!(r, Ok(()));
            }
        }
    }

    /// Any signer below the target is refused and changes nothing.
    #[test]
    fn no_one_below_the_target_can_revoke(len in 2usize..6, t_seed in 0usize..6, s_seed in 0usize..6) {
        let c = chain_of(len);
        let t = t_seed % (len - 1);
        // key(s) issued link s (s < len) or is the leaf's subject (s == len).
        let s = t + 1 + s_seed % (len - t);
        let mut log = RevocationLog::new();
        prop_assert_eq!(holder(&mut log, &key(s as u8), &c, t), Err(E::RevokerNotAncestor));
        prop_assert_eq!(log.epoch(), 0);
    }

    /// The epoch never decreases and the revoked set never shrinks, whatever is applied.
    #[test]
    fn log_is_monotone(ops in proptest::collection::vec((0u8..4, 0usize..3, 0u8..3), 1..12)) {
        let c = chain3();
        let a = attestors();
        let mut log = RevocationLog::new();
        let mut revoked: Vec<String> = Vec::new();
        for (op, i, k) in ops {
            let before = log.epoch();
            let who = [root(), key(1), key(2)];
            let _ = match op {
                0 => holder(&mut log, &who[k as usize], &c, i),
                1 => log.attest(determination(Determination::Disqualify, &who[k as usize], &[&att(1), &att(3)]), &a),
                2 => log.attest(determination(Determination::Reinstate, &who[k as usize], &[&att(2), &att(3)]), &a),
                _ => log.attest(determination(Determination::Reinstate, &who[k as usize], &[&att(2)]), &a),
            };
            prop_assert!(log.epoch() >= before);
            for r in &revoked {
                prop_assert!(log.is_revoked(r));
            }
            for l in &c {
                if log.is_revoked(&l.id().to_hex()) && !revoked.contains(&l.id().to_hex()) {
                    revoked.push(l.id().to_hex());
                }
            }
        }
    }
}

// ---- attested disqualification ----

fn att(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[100 + n; 32])
}

fn attestors() -> Attestors {
    Attestors::new(
        vec![
            att(1).verifying_key(),
            att(2).verifying_key(),
            att(3).verifying_key(),
        ],
        2,
    )
    .unwrap()
}

/// Each call is a fresh determination: its `at_ms` (the per-subject sequence) is newer
/// than every earlier one made here.
fn determination(d: Determination, who: &SigningKey, by: &[&SigningKey]) -> SignedDisqualification {
    static SEQ: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let at = NOW + SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: d,
            subject: who.kid(),
            evidence: [7; 32],
            at_ms: at,
        },
        by,
    )
    .unwrap()
}

#[test]
fn disqualifying_an_issuer_kills_everything_below_it() {
    let c = chain3();
    let mut log = RevocationLog::new();
    let d = determination(Determination::Disqualify, &key(2), &[&att(1), &att(2)]);
    assert_eq!(log.attest(d, &attestors()), Ok(Accepted::Appended(1)));
    assert_eq!(live(&c, &log), Err(E::Disqualified));
    assert_eq!(live(&c[..2], &log), Err(E::Disqualified), "key(2) holds c1");
    assert_eq!(live(&c[..1], &log), Ok(()));
    // A sibling subtree issued by key(1) to someone else is untouched.
    let sib = delegate(
        &c[0],
        &key(1),
        &grant(&kid_of(&key(4)), &["tool:x"], &DX, FAR, 1),
        NOW,
    )
    .unwrap();
    assert_eq!(live(&[c[0].clone(), sib], &log), Ok(()));
}

#[test]
fn reinstatement_by_the_threshold_lifts_a_disqualification() {
    let c = chain3();
    let a = attestors();
    let mut log = RevocationLog::new();
    log.attest(
        determination(Determination::Disqualify, &key(1), &[&att(1), &att(2)]),
        &a,
    )
    .unwrap();
    assert_eq!(live(&c, &log), Err(E::Disqualified));
    log.attest(
        determination(Determination::Reinstate, &key(1), &[&att(2), &att(3)]),
        &a,
    )
    .unwrap();
    assert_eq!(live(&c, &log), Ok(()));
    assert_eq!(log.epoch(), 2, "both determinations stay in the log");
}

#[test]
fn fewer_than_k_distinct_known_attestors_is_refused() {
    let a = attestors();
    let mut log = RevocationLog::new();
    let one = determination(Determination::Disqualify, &key(1), &[&att(1)]);
    assert_eq!(log.attest(one, &a), Err(E::AttestationInsufficient));
    let twice = determination(Determination::Disqualify, &key(1), &[&att(1), &att(1)]);
    assert_eq!(log.attest(twice, &a), Err(E::AttestationInsufficient));
    let stranger = determination(Determination::Disqualify, &key(1), &[&att(1), &key(9)]);
    assert_eq!(log.attest(stranger, &a), Err(E::AttestationInsufficient));
    let operator = determination(Determination::Disqualify, &key(1), &[&root(), &key(1)]);
    assert_eq!(log.attest(operator, &a), Err(E::AttestationInsufficient));
    assert_eq!(log.epoch(), 0);
}

#[test]
fn attestor_set_rules() {
    let k = |n| att(n).verifying_key();
    assert!(Attestors::new(vec![k(1), k(2)], 1).is_err(), "k >= 2");
    assert!(Attestors::new(vec![k(1), k(2)], 3).is_err(), "k <= n");
    assert!(Attestors::new(vec![k(1), k(1)], 2).is_err(), "distinct");
    assert!(Attestors::new(vec![k(1), k(2)], 2).is_ok());
}

#[test]
fn a_holder_notice_is_not_a_determination_and_back() {
    let c = chain3();
    let h = notice(&root(), &c[0]).to_jcs().unwrap();
    assert!(SignedDisqualification::parse(&h).is_err());
    let d = determination(Determination::Disqualify, &key(1), &[&att(1), &att(2)]);
    assert!(SignedRevocation::parse(&d.to_jcs().unwrap()).is_err());
}

#[test]
fn a_source_without_a_disqualification_feed_refuses_the_live_path() {
    let c = chain3();
    let r = verify_chain_live(&c, &Anchors, &Revs::clean(), NOW);
    assert_eq!(r.unwrap_err(), E::StoreUnavailable);
    // The unscoped path keeps its old behaviour (no principals asked).
    assert!(verify_chain(&c, &keys(), &Revs::clean(), NOW).is_ok());
}

// ---- records, entries and the hash chain ----

fn full_log(a: &Attestors) -> RevocationLog {
    let c = chain3();
    let mut log = RevocationLog::with_attestors(Some(a.clone()));
    holder(&mut log, &key(1), &c, 1).unwrap();
    log.revoke_anchor(
        SignedRevocation::issue(&root(), c[2].id(), NOW).unwrap(),
        &keys(),
        NOW,
    )
    .unwrap();
    log.attest_current(determination(
        Determination::Disqualify,
        &key(2),
        &[&att(1), &att(2)],
    ))
    .unwrap();
    log.attest_current(determination(
        Determination::Reinstate,
        &key(2),
        &[&att(1), &att(3)],
    ))
    .unwrap();
    log
}

#[test]
fn entries_round_trip_chain_and_replay_under_the_same_rules() {
    let a = attestors();
    let log = full_log(&a);
    let mut again = RevocationLog::with_attestors(Some(a.clone()));
    let mut prev = [0u8; 32];
    for e in log.entries() {
        assert_eq!(e.prev(), &prev, "each entry commits to the previous one");
        prev = *e.hash();
        let parsed = Entry::parse(e.jcs()).unwrap();
        assert_eq!(&parsed, e);
        again.replay(parsed, Some(&keys())).unwrap();
    }
    assert_eq!(again.epoch(), 4);
    assert_eq!(again.head(), log.head());
    assert_eq!(live(&chain3(), &again), Err(E::Revoked));
    // The holder record keeps only the chain up to its target.
    let Record::Holder { chain, .. } = log.entries()[0].record() else {
        panic!()
    };
    assert_eq!(chain.len(), 2);
}

#[test]
fn replay_refuses_without_trust_out_of_order_and_twice() {
    let a = attestors();
    let log = full_log(&a);
    let es = log.entries().to_vec();
    // No anchor keys: a holder record does not replay.
    let mut r = RevocationLog::with_attestors(Some(a.clone()));
    assert_eq!(
        r.replay(es[0].clone(), None::<&Keys>),
        Err(E::UntrustedRoot)
    );
    // Skipping an entry breaks the chain.
    let mut r = RevocationLog::with_attestors(Some(a.clone()));
    assert_eq!(
        r.replay(es[1].clone(), Some(&keys())),
        Err(E::StaleDetermination)
    );
    // The same entry twice does not chain either.
    let mut r = RevocationLog::with_attestors(Some(a.clone()));
    r.replay(es[0].clone(), Some(&keys())).unwrap();
    assert!(r.replay(es[0].clone(), Some(&keys())).is_err());
    assert_eq!(r.epoch(), 1);
}

#[test]
fn replay_refuses_a_determination_from_another_attestor_set() {
    // The genesis set given at replay differs from the one the records were accepted
    // under: the determinations do not verify, replay refuses (fail closed).
    let a = attestors();
    let log = full_log(&a);
    let other = Attestors::new(vec![att(4).verifying_key(), att(5).verifying_key()], 2).unwrap();
    let es = log.entries().to_vec();
    let mut r = RevocationLog::with_attestors(Some(other));
    r.replay(es[0].clone(), Some(&keys())).unwrap();
    r.replay(es[1].clone(), Some(&keys())).unwrap();
    assert_eq!(
        r.replay(es[2].clone(), Some(&keys())),
        Err(E::AttestationInsufficient)
    );
    assert!(!r.is_disqualified(&kid_of(&key(2))));
}

#[test]
fn a_non_canonical_or_relinked_entry_is_refused() {
    let a = attestors();
    let log = full_log(&a);
    let mut bytes = log.entries()[0].jcs().to_vec();
    bytes.insert(1, b' ');
    assert!(Entry::parse(&bytes).is_err());
    let mut bytes = log.entries()[0].record().to_jcs().unwrap();
    bytes.insert(1, b' ');
    assert!(Record::parse(&bytes).is_err());
}

// ---- attestor rotation ----

fn rotation(next: &[u8], seq: u64, by: &[&SigningKey]) -> SignedRotation {
    let keys = next.iter().map(|n| att(*n).verifying_key()).collect();
    SignedRotation::issue(Attestors::new(keys, 2).unwrap(), seq, by).unwrap()
}

#[test]
fn rotation_needs_k_of_the_current_set_and_the_next_number() {
    let mut log = RevocationLog::with_attestors(Some(attestors()));
    // Signed by the new set only: refused.
    assert_eq!(
        log.rotate(rotation(&[4, 5], 1, &[&att(4), &att(5)])),
        Err(E::AttestationInsufficient)
    );
    // Out of sequence: refused.
    assert_eq!(
        log.rotate(rotation(&[4, 5], 2, &[&att(1), &att(2)])),
        Err(E::StaleDetermination)
    );
    let r1 = rotation(&[4, 5], 1, &[&att(1), &att(2)]);
    assert_eq!(log.rotate(r1.clone()), Ok(Accepted::Appended(1)));
    // Replaying the same rotation: refused.
    assert!(log.rotate(r1).is_err());
    // The old set no longer decides; the new one does.
    let old = determination(Determination::Disqualify, &key(2), &[&att(1), &att(2)]);
    assert_eq!(log.attest_current(old), Err(E::AttestationInsufficient));
    let new = determination(Determination::Disqualify, &key(2), &[&att(4), &att(5)]);
    assert_eq!(log.attest_current(new), Ok(Accepted::Appended(2)));
}

#[test]
fn rotation_does_not_lock_replay_each_record_uses_the_set_of_its_position() {
    let mut log = RevocationLog::with_attestors(Some(attestors()));
    log.attest_current(determination(
        Determination::Disqualify,
        &key(1),
        &[&att(1), &att(2)],
    ))
    .unwrap();
    log.rotate(rotation(&[4, 5], 1, &[&att(2), &att(3)]))
        .unwrap();
    log.attest_current(determination(
        Determination::Reinstate,
        &key(1),
        &[&att(4), &att(5)],
    ))
    .unwrap();
    // Replay from the genesis set: every record verifies against its own set.
    let mut r = RevocationLog::with_attestors(Some(attestors()));
    for e in log.entries() {
        r.replay(e.clone(), None::<&Keys>).unwrap();
    }
    assert_eq!(r.head(), log.head());
    assert!(!r.is_disqualified(&kid_of(&key(1))));
}

// ---- staleness bound ----

struct Replica {
    log: RevocationLog,
    synced: i64,
}
impl RevocationSource for Replica {
    fn any_revoked(&self, ids: &[String], now: i64) -> Result<bool, StoreError> {
        self.log.any_revoked(ids, now)
    }
    fn min_epoch(&self, k: &str) -> Result<u64, StoreError> {
        self.log.min_epoch(k)
    }
    fn any_disqualified(&self, kids: &[String], now: i64) -> Result<bool, StoreError> {
        self.log.any_disqualified(kids, now)
    }
}
impl RevocationFreshness for Replica {
    fn synced_at_ms(&self) -> Result<i64, StoreError> {
        Ok(self.synced)
    }
}

#[test]
fn stale_revocation_state_refuses() {
    let c = chain3();
    let bound = 5_000;
    let fresh = StalenessBound::new(
        Replica {
            log: RevocationLog::new(),
            synced: NOW - bound,
        },
        bound,
    );
    assert!(
        verify_chain_live(&c, &Anchors, &fresh, NOW).is_ok(),
        "exactly at the bound"
    );
    let stale = StalenessBound::new(
        Replica {
            log: RevocationLog::new(),
            synced: NOW - bound - 1,
        },
        bound,
    );
    assert_eq!(
        verify_chain_live(&c, &Anchors, &stale, NOW).unwrap_err(),
        E::StoreUnavailable
    );
    assert_eq!(
        verify_chain(&c, &keys(), &stale, NOW).unwrap_err(),
        E::StoreUnavailable
    );
    let never = StalenessBound::new(
        Replica {
            log: RevocationLog::new(),
            synced: i64::MIN,
        },
        bound,
    );
    assert_eq!(
        verify_chain(&c, &keys(), &never, NOW).unwrap_err(),
        E::StoreUnavailable
    );
    let ahead = StalenessBound::new(
        Replica {
            log: RevocationLog::new(),
            synced: NOW + 10,
        },
        0,
    );
    assert!(
        verify_chain(&c, &keys(), &ahead, NOW).is_ok(),
        "a sync ahead of now is fresh"
    );
}

proptest! {
    /// `fresh_enough` is exactly `now - synced <= bound`, with overflow refusing.
    #[test]
    fn fresh_enough_is_exact(s in any::<i64>(), n in any::<i64>(), b in 0i64..i64::MAX) {
        let want = (n as i128) - (s as i128) <= b as i128 && n.checked_sub(s).is_some();
        prop_assert_eq!(fresh_enough(s, n, b), want);
    }
}
