//! The PEP's view of time (U-EXPIRY, E13 decided 2026-12-02).
//!
//! dos-pep reads no clock (U-CORE). Wall time comes from the request (`now_unix_ms`) and
//! monotonic time from a `MonotonicClock` the caller supplies (the gateway or kernel owns
//! the real one); this module only compares numbers. The PEP keeps an anchor: the last
//! accepted `now` and the monotonic reading the caller gave when it was accepted. A `now` more than
//! `max_skew_ms` ahead of `anchor.now + monotonic elapsed since then` is a clock jump:
//! refused, and the anchor (the high-water mark) does not move. A `now` behind the anchor
//! is accepted but clamped to it, so a clock moved backwards cannot revive a token.

use std::sync::{Mutex, PoisonError};

/// Default bound on how far one call may move the clock ahead: 5 minutes.
pub const DEFAULT_MAX_SKEW_MS: i64 = 5 * 60 * 1000;

/// A monotonic time source in milliseconds from an arbitrary fixed origin, supplied by the
/// caller (for example a wrapper over `std::time::Instant` in the gateway). It must not go
/// backwards; if it does, dos-pep treats the step as zero (the bound only gets tighter).
/// A source that stops while the host sleeps makes `clock_jump` fire after a long sleep,
/// which fails closed.
pub trait MonotonicClock: Sync {
    fn now_ms(&self) -> u64;
}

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

    pub(crate) fn mono(&self) -> &'a dyn MonotonicClock {
        self.mono
    }

    pub(crate) fn high_water(&self) -> Option<i64> {
        self.anchor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map(|a| a.now)
    }
}
