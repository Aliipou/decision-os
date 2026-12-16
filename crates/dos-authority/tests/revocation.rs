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
    Accepted, Attestors, AuthorityError as E, Determination, DisqualificationNotice, OwnerKind,
    Record, RevocationLog, SignedDisqualification, SignedRevocation, TrustAnchor, TrustAnchors,
    verify_chain, verify_chain_live,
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

fn determination(d: Determination, who: &SigningKey, by: &[&SigningKey]) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: d,
            subject: who.kid(),
            evidence: [7; 32],
            at_ms: NOW,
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

// ---- records ----

#[test]
fn records_round_trip_and_replay() {
    let c = chain3();
    let a = attestors();
    let mut log = RevocationLog::new();
    holder(&mut log, &key(1), &c, 1).unwrap();
    log.revoke_anchor(
        SignedRevocation::issue(&root(), c[2].id(), NOW).unwrap(),
        &keys(),
        NOW,
    )
    .unwrap();
    log.attest(
        determination(Determination::Disqualify, &key(2), &[&att(1), &att(2)]),
        &a,
    )
    .unwrap();
    log.attest(
        determination(Determination::Reinstate, &key(2), &[&att(1), &att(3)]),
        &a,
    )
    .unwrap();
    let mut again = RevocationLog::new();
    for r in log.records() {
        let bytes = r.to_jcs().unwrap();
        let parsed = Record::parse(&bytes).unwrap();
        assert_eq!(&parsed, r);
        again.replay(parsed, Some(&a)).unwrap();
    }
    assert_eq!(again.epoch(), 4);
    assert_eq!(live(&c, &again), Err(E::Revoked));
    // The holder record keeps only the chain up to its target.
    let Record::Holder { chain, .. } = &log.records()[0] else {
        panic!()
    };
    assert_eq!(chain.len(), 2);
}

#[test]
fn replay_refuses_a_reinstatement_it_cannot_verify_and_a_duplicate() {
    let a = attestors();
    let mut log = RevocationLog::new();
    log.attest(
        determination(Determination::Disqualify, &key(2), &[&att(1), &att(2)]),
        &a,
    )
    .unwrap();
    log.attest(
        determination(Determination::Reinstate, &key(2), &[&att(1), &att(3)]),
        &a,
    )
    .unwrap();
    let recs = log.records().to_vec();
    let mut r = RevocationLog::new();
    r.replay(recs[0].clone(), None).unwrap();
    assert_eq!(
        r.replay(recs[1].clone(), None),
        Err(E::AttestationInsufficient)
    );
    assert!(
        r.is_disqualified(&kid_of(&key(2))),
        "fails closed: still disqualified"
    );
    assert_eq!(r.replay(recs[0].clone(), None), Err(E::BadValue));
}

#[test]
fn replay_refuses_a_reinstatement_from_another_attestor_set() {
    // The configured set changed since the record was written: the reinstatement no longer
    // verifies, so it is not applied (the key stays disqualified, replay refuses).
    let a = attestors();
    let mut log = RevocationLog::new();
    log.attest(
        determination(Determination::Disqualify, &key(2), &[&att(1), &att(2)]),
        &a,
    )
    .unwrap();
    log.attest(
        determination(Determination::Reinstate, &key(2), &[&att(1), &att(3)]),
        &a,
    )
    .unwrap();
    let other = Attestors::new(vec![att(4).verifying_key(), att(5).verifying_key()], 2).unwrap();
    let recs = log.records().to_vec();
    let mut r = RevocationLog::new();
    r.replay(recs[0].clone(), Some(&other)).unwrap();
    assert_eq!(
        r.replay(recs[1].clone(), Some(&other)),
        Err(E::AttestationInsufficient)
    );
    assert!(r.is_disqualified(&kid_of(&key(2))));
}

#[test]
fn a_non_canonical_record_is_refused() {
    let c = chain3();
    let mut log = RevocationLog::new();
    holder(&mut log, &key(1), &c, 1).unwrap();
    let mut bytes = log.records()[0].to_jcs().unwrap();
    bytes.insert(1, b' ');
    assert!(Record::parse(&bytes).is_err());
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
