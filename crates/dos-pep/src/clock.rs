//! The PEP's view of time (U-EXPIRY, E13 decided 2026-12-02).
//!
//! Wall time comes from the request (`now_unix_ms`). The PEP keeps an anchor: the last
//! accepted `now` and a monotonic reading taken when it was accepted. A `now` more than
//! `max_skew_ms` ahead of `anchor.now + monotonic elapsed since then` is a clock jump:
//! refused, and the anchor (the high-water mark) does not move. A `now` behind the anchor
//! is accepted but clamped to it, so a clock moved backwards cannot revive a token.

use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

/// Default bound on how far one call may move the clock ahead: 5 minutes.
pub const DEFAULT_MAX_SKEW_MS: i64 = 5 * 60 * 1000;

/// A monotonic time source in milliseconds from an arbitrary fixed origin.
pub trait MonotonicClock: Sync {
    fn now_ms(&self) -> u64;
}

/// The process monotonic clock (`std::time::Instant`). On some systems it stops while
/// the machine sleeps; a host that suspends can supply a source that counts sleep.
pub struct StdMonotonic;

impl MonotonicClock for StdMonotonic {
    fn now_ms(&self) -> u64 {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        let origin = *ORIGIN.get_or_init(Instant::now);
        u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

pub(crate) static STD_MONOTONIC: StdMonotonic = StdMonotonic;

#[derive(Clone, Copy)]
struct Anchor {
    now: i64,
    mono: u64,
}

pub(crate) struct Clock<'a> {
    mono: &'a dyn MonotonicClock,
    max_skew: i64,
    anchor: Mutex<Option<Anchor>>,
}

impl<'a> Clock<'a> {
    pub(crate) fn new(mono: &'a dyn MonotonicClock, max_skew_ms: i64) -> Self {
        Clock {
            mono,
            max_skew: max_skew_ms.max(0),
            anchor: Mutex::new(None),
        }
    }

    /// The effective time for an in-range `now`, or `None` for a clock jump (nothing
    /// changes then). The state is two integers written together, so a poisoned lock
    /// still holds a consistent value and is recovered.
    pub(crate) fn read(&self, now: i64) -> Option<i64> {
        let mut guard = self.anchor.lock().unwrap_or_else(PoisonError::into_inner);
        let mono = self.mono.now_ms();
        let Some(a) = *guard else {
            *guard = Some(Anchor { now, mono });
            return Some(now);
        };
        let elapsed = i64::try_from(mono.saturating_sub(a.mono)).unwrap_or(i64::MAX);
        let bound = a.now.saturating_add(elapsed).saturating_add(self.max_skew);
        if now > bound {
            return None;
        }
        if now < a.now {
            return Some(a.now);
        }
        // max: a monotonic source that went backwards must not widen later bounds
        *guard = Some(Anchor {
            now,
            mono: mono.max(a.mono),
        });
        Some(now)
    }

    pub(crate) fn high_water(&self) -> Option<i64> {
        self.anchor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map(|a| a.now)
    }
}
