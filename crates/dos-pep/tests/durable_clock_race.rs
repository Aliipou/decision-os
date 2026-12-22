//! The store's mark moved between the PEP's clock read and its spend (another process
//! raised it): the checks are re-run at the returned mark, so a key, capability or
//! revocation that lapsed in between is refused (design/pep-durable-clock.md, S3 note).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::store::{KeyStore, Spend, SpendAt, SpentStore, StoreError};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Pep, Request};
use std::sync::atomic::Ordering;

/// Trusts the test key only before `until`.
struct KeysUntil {
    kid: String,
    key: [u8; 32],
    until: i64,
}
impl KeyStore for KeysUntil {
    fn verifying_key(&self, kid: &str, now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid && now < self.until).then_some(self.key))
    }
}

/// Reports no mark when read, then (as if another process raised it meanwhile) a mark
/// `jump` ahead of the caller's `now` from the spend.
struct JumpingStore {
    inner: Spent,
    jump: i64,
}
impl SpentStore for JumpingStore {
    fn try_spend(&self, id: &str, exp: i64) -> Result<Spend, StoreError> {
        self.inner.try_spend(id, exp)
    }
    fn try_spend_at(&self, id: &str, exp: i64, now: i64) -> Result<SpendAt, StoreError> {
        let high_water = now + self.jump;
        if high_water >= exp {
            return Ok(SpendAt {
                spend: Spend::AlreadySpent,
                high_water,
            });
        }
        let spend = self.inner.try_spend(id, exp)?;
        Ok(SpendAt { spend, high_water })
    }
}

fn run(keys_until: i64, jump: i64) -> (Result<(), Code>, usize) {
    let env = Env::new();
    let keys = KeysUntil {
        kid: env.sk.kid().to_hex(),
        key: env.sk.verifying_key().to_bytes(),
        until: keys_until,
    };
    let store = JumpingStore {
        inner: Spent {
            invalid: Default::default(),
            inner: Default::default(),
            fail: Default::default(),
        },
        jump,
    };
    let pep = Pep::new(&keys, &env.rev, &store, &env.audit);
    let dec = Dec::allow();
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let r = pep
        .execute(&req, |_p| {
            env.effects.fetch_add(1, Ordering::SeqCst);
            Ok::<(), ()>(())
        })
        .map(|_| ())
        .map_err(|r| r.code);
    (r, env.effect_count())
}

#[test]
fn key_lapsed_at_the_raised_mark_is_refused() {
    // Key trusted until NOW + 100; the mark jumps to NOW + 500 during the spend.
    let (r, effects) = run(NOW + 100, 500);
    assert_eq!(r, Err(Code::UnknownKid));
    assert_eq!(effects, 0);
}

#[test]
fn mark_jump_past_token_expiry_is_refused_as_expired() {
    let (r, effects) = run(i64::MAX, EXPIRES - NOW);
    assert_eq!(r, Err(Code::Expired));
    assert_eq!(effects, 0);
}

#[test]
fn mark_jump_that_lapses_nothing_still_grants() {
    let (r, effects) = run(NOW + 1_000, 500);
    assert_eq!(r, Ok(()));
    assert_eq!(effects, 1);
}
