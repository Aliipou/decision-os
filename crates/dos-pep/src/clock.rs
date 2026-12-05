//! The PEP's view of time (U-EXPIRY, E13 decided 2026-12-02; red team RT-E13-01 to 06).
//!
//! dos-pep reads no clock (U-CORE). Wall time comes from the request (`now_unix_ms`) and
//! monotonic time from a `MonotonicClock` the caller supplies (the gateway or kernel owns
//! the real one); this module only compares numbers.
//!
//! The PEP keeps an anchor: the last accepted `now` (the high-water mark) and the
//! monotonic reading taken then. A `now` more than `max_skew_ms` ahead of
//! `anchor.now + monotonic elapsed since then` is a clock jump: refused. A `now` behind the
//! anchor is accepted but clamped to it, so a clock moved backwards cannot revive a token.
//!
//! Rules that keep a request from steering the mark:
//! * The state moves only in `settle`, which `check::run` calls after the signature and the
//!   signed fields of the decision are verified (RT-E13-01/02). A request that fails
//!   earlier (no decision, bad signature, unknown key) never changes it.
//! * A reading is "vouched" when the verified decision's own validity covers it:
//!   `now <= token_expires_at_ms + max_skew`. The first anchor is set only by a vouched
//!   reading (it has no monotonic bound, so the signed window bounds it). A forward reading
//!   that is not vouched moves the mark at most to `anchor.now + monotonic elapsed`: a
//!   replayed, expired decision cannot walk the mark ahead of real time.
//! * Resync (RT-E13-03): after a real forward step larger than the skew (host suspend with
//!   a source that stops in sleep, NTP correction, VM resume), every call is a jump. When
//!   `RESYNC_READINGS` consecutive vouched jump readings agree with the first of them (wall
//!   time advanced as much as monotonic time, within the skew) over at least
//!   `max(2 * max_skew, MIN_RESYNC_SPAN_MS)` of monotonic time, the last of them is still
//!   refused `clock_jump`, its refused entry records the resync, and only after that entry
//!   is written does the anchor move to it. Later calls are judged from there.
//! * A monotonic reading that disagrees with the wall clock and claims more than
//!   `MAX_UNCONFIRMED_ELAPSED_MS` is credited only that much and never adopted as the
//!   anchor (RT-E13-04). A reading behind the anchor re-bases it (no credit for that step).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, PoisonError};

/// Default bound on how far one call may move the clock ahead: 5 minutes.
pub const DEFAULT_MAX_SKEW_MS: i64 = 5 * 60 * 1000;
/// Consecutive consistent vouched jump readings needed to resynchronise the anchor.
pub const RESYNC_READINGS: u32 = 5;
/// The least monotonic time those readings must span (with a zero skew too): 1 minute.
pub const MIN_RESYNC_SPAN_MS: i64 = 60 * 1000;
/// The most monotonic elapsed time one call may be credited when it does not agree with
/// the wall clock (a glitching or swapped source): 24 hours.
pub const MAX_UNCONFIRMED_ELAPSED_MS: i64 = 24 * 60 * 60 * 1000;

/// A monotonic time source in milliseconds from an arbitrary fixed origin, supplied by the
/// caller (for example a wrapper over `std::time::Instant` in the gateway). It must not go
/// backwards; if it does, dos-pep re-bases on the new reading and credits no elapsed time
/// for that step. A reading far ahead of the wall clock is not adopted. A source that stops
/// while the host sleeps makes `clock_jump` fire after a long sleep until the resync above.
/// A source that panics is a refusal (`clock_unavailable`).
pub trait MonotonicClock: Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Clone, Copy)]
struct Anchor {
    now: i64,
    mono: u64,
}

#[derive(Clone, Copy)]
struct Pending {
    first_now: i64,
    first_mono: u64,
    count: u32,
}

#[derive(Default)]
struct State {
    anchor: Option<Anchor>,
    pending: Option<Pending>,
}

/// One reading taken at the start of a call. Nothing is stored until `settle`.
pub(crate) struct Reading {
    now: i64,
    mono: u64,
    /// False for an out-of-range `now`: refused as `bad_time`, never touches the state.
    in_range: bool,
    /// Provisional time for the key lookup: `now`, or the mark when `now` is behind it.
    pub(crate) provisional: i64,
}

/// What `settle` decided.
pub(crate) enum Settled {
    /// The time the remaining checks use.
    Accepted(i64),
    Jump,
    /// A jump that completes a resync: refuse it, record `from` (the old mark) in the
    /// refused entry, and call `commit_resync` once that entry is written.
    Resync {
        from: i64,
    },
}

pub(crate) struct Clock<'a> {
    mono: &'a dyn MonotonicClock,
    max_skew: i64,
    state: Mutex<State>,
}

#[derive(PartialEq, Eq)]
enum Class {
    First,
    Advance,
    Behind,
    Jump,
}

fn ms(a: u64, b: u64) -> i64 {
    i64::try_from(a.saturating_sub(b)).unwrap_or(i64::MAX)
}

impl<'a> Clock<'a> {
    pub(crate) fn new(mono: &'a dyn MonotonicClock, max_skew_ms: i64) -> Self {
        Clock {
            mono,
            max_skew: max_skew_ms.max(0),
            state: Mutex::new(State::default()),
        }
    }

    /// Changes the skew and keeps the anchor and the high-water mark (RT-E13-06).
    pub(crate) fn set_skew(&mut self, max_skew_ms: i64) {
        self.max_skew = max_skew_ms.max(0);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // The state is written whole under the lock; a poisoned lock still holds a
        // consistent value.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Monotonic credit since the anchor, and whether the reading is plausible.
    fn elapsed(&self, a: Anchor, now: i64, mono: u64) -> (i64, bool) {
        let raw = ms(mono, a.mono);
        let wall = now.saturating_sub(a.now);
        let agrees = raw.saturating_sub(wall).saturating_abs() <= self.max_skew;
        if raw <= MAX_UNCONFIRMED_ELAPSED_MS || agrees {
            (raw, true)
        } else {
            (MAX_UNCONFIRMED_ELAPSED_MS, false)
        }
    }

    fn classify(&self, st: &State, now: i64, mono: u64) -> Class {
        let Some(a) = st.anchor else {
            return Class::First;
        };
        let (credit, _) = self.elapsed(a, now, mono);
        if now > a.now.saturating_add(credit).saturating_add(self.max_skew) {
            Class::Jump
        } else if now < a.now {
            Class::Behind
        } else {
            Class::Advance
        }
    }

    /// Reads the monotonic source (a panic is `Err`). Changes nothing.
    pub(crate) fn peek(&self, now: i64) -> Result<Reading, ()> {
        if !crate::check::in_range(now) {
            return Ok(Reading {
                now,
                mono: 0,
                in_range: false,
                provisional: now,
            });
        }
        let mono = catch_unwind(AssertUnwindSafe(|| self.mono.now_ms())).map_err(|_| ())?;
        let provisional = match self.lock().anchor {
            Some(a) if now < a.now => a.now,
            _ => now,
        };
        Ok(Reading {
            now,
            mono,
            in_range: true,
            provisional,
        })
    }

    /// Commits a reading after the decision verified. `expires_at` is the signed
    /// `token_expires_at_ms`, if it is an integer.
    pub(crate) fn settle(&self, r: &Reading, expires_at: Option<i64>) -> Settled {
        if !r.in_range {
            return Settled::Accepted(r.now);
        }
        let vouched = expires_at.is_some_and(|e| r.now <= e.saturating_add(self.max_skew));
        let mut st = self.lock();
        match self.classify(&st, r.now, r.mono) {
            Class::First => {
                if vouched {
                    st.anchor = Some(Anchor {
                        now: r.now,
                        mono: r.mono,
                    });
                }
                Settled::Accepted(r.now)
            }
            Class::Behind => match st.anchor {
                Some(a) => Settled::Accepted(a.now),
                None => Settled::Accepted(r.now),
            },
            Class::Advance => {
                if let Some(a) = st.anchor {
                    let (credit, plausible) = self.elapsed(a, r.now, r.mono);
                    let mark = if vouched {
                        r.now
                    } else {
                        r.now.min(a.now.saturating_add(credit))
                    };
                    // An implausible reading is not adopted; a backwards one re-bases.
                    let mono = if plausible || r.mono < a.mono {
                        r.mono
                    } else {
                        a.mono
                    };
                    st.anchor = Some(Anchor {
                        now: mark.max(a.now),
                        mono,
                    });
                }
                st.pending = None;
                Settled::Accepted(r.now)
            }
            Class::Jump => self.note_jump(&mut st, r, vouched),
        }
    }

    fn note_jump(&self, st: &mut State, r: &Reading, vouched: bool) -> Settled {
        if !vouched {
            st.pending = None;
            return Settled::Jump;
        }
        let next = match st.pending {
            Some(p)
                if r.mono >= p.first_mono
                    && r.now >= p.first_now
                    && r.now
                        .saturating_sub(p.first_now)
                        .saturating_sub(ms(r.mono, p.first_mono))
                        .saturating_abs()
                        <= self.max_skew =>
            {
                Pending {
                    count: p.count.saturating_add(1),
                    ..p
                }
            }
            _ => Pending {
                first_now: r.now,
                first_mono: r.mono,
                count: 1,
            },
        };
        st.pending = Some(next);
        let span = ms(r.mono, next.first_mono);
        let need = self.max_skew.saturating_mul(2).max(MIN_RESYNC_SPAN_MS);
        if next.count >= RESYNC_READINGS && span >= need {
            return Settled::Resync {
                from: st.anchor.map_or(r.now, |a| a.now),
            };
        }
        Settled::Jump
    }

    /// Moves the anchor to a resync reading, after its refused entry was written. A
    /// concurrent call that already moved the mark further wins.
    pub(crate) fn commit_resync(&self, r: &Reading) {
        let mut st = self.lock();
        if st.anchor.is_none_or(|a| r.now > a.now) {
            st.anchor = Some(Anchor {
                now: r.now,
                mono: r.mono,
            });
        }
        st.pending = None;
    }

    pub(crate) fn high_water(&self) -> Option<i64> {
        self.lock().anchor.map(|a| a.now)
    }
}
