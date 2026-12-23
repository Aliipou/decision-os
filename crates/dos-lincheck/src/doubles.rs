//! Store test doubles for the checker's self-test.
//!
//! - [`ModelStore`]: the spec under one lock: every history must be linearizable
//!   (positive control; a checker that rejected it would be unsound).
//! - [`CheckThenSetStore`]: a deliberately broken spend: the "is it spent?" check and the
//!   insert are two separate critical sections (the classic non-atomic check-then-set).
//!   Two concurrent spends of one token can both return `First`; the checker must reject
//!   such histories (negative control; a checker that accepted them would be vacuous).
//! - [`MarkLaggingStore`]: a deliberately broken mark: the spend reads the mark in one
//!   critical section and raises it in another, so a concurrent purge's raise can be
//!   lost (the RT-4 class of bug: a purged expiry no longer bounded by the mark).

use crate::spec::{Op, Ret, State};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A store a workload can drive.
pub trait LinTarget: Send + Sync {
    fn apply(&self, op: &Op) -> Ret;
}

#[derive(Default)]
pub struct ModelStore {
    state: Mutex<State>,
}

impl LinTarget for ModelStore {
    fn apply(&self, op: &Op) -> Ret {
        let mut s = lock(&self.state);
        let (next, r) = s.step(op);
        *s = next;
        r
    }
}

#[derive(Default)]
pub struct CheckThenSetStore {
    state: Mutex<State>,
}

impl LinTarget for CheckThenSetStore {
    fn apply(&self, op: &Op) -> Ret {
        let Op::SpendAt { token, exp, now } = *op else {
            let mut s = lock(&self.state);
            let (next, r) = s.step(op);
            *s = next;
            return r;
        };
        // critical section 1: raise the mark, check
        let (hw, absent) = {
            let mut s = lock(&self.state);
            let hw = s.mark.map_or(now, |m| m.max(now));
            s.mark = Some(hw);
            (hw, !s.spent.contains_key(&token))
        };
        if hw >= exp {
            return Ret::Spend {
                first: false,
                high_water: hw,
            };
        }
        // the window: another spender can pass the same check here
        std::thread::sleep(Duration::from_micros(200));
        // critical section 2: set
        let mut s = lock(&self.state);
        let stored = s.spent.entry(token).or_insert(exp);
        if *stored < exp {
            *stored = exp;
        }
        Ret::Spend {
            first: absent,
            high_water: hw,
        }
    }
}

#[derive(Default)]
pub struct MarkLaggingStore {
    state: Mutex<State>,
}

impl LinTarget for MarkLaggingStore {
    fn apply(&self, op: &Op) -> Ret {
        let Op::SpendAt { now, .. } = *op else {
            let mut s = lock(&self.state);
            let (next, r) = s.step(op);
            *s = next;
            return r;
        };
        let seen = lock(&self.state).mark; // read the mark ...
        std::thread::sleep(Duration::from_micros(200));
        let mut s = lock(&self.state);
        s.mark = seen; // ... and write back a stale one: a concurrent raise is lost
        let (next, r) = s.step(op);
        *s = next;
        let _ = now;
        r
    }
}
