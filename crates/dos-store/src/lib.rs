//! Decision OS stores: durable, atomic one-time spend of token ids (U-ONCE).
//!
//! Backends: [`FileSpentStore`] (one `O_EXCL` marker per token), [`SqliteSpentStore`]
//! (primary-key insert in WAL mode) and, behind the `memory` feature, the
//! single-process `MemorySpentStore`. Every error is [`StoreError::Unavailable`]
//! (fail closed); `Spend::First` is returned only once the record is durable.
//! Design: `design/store.md`.

pub use dos_core::store::{Spend, SpendAt, SpentStore, StoreError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A named crash/fault boundary (DOS-P02). With the test-only `failpoints` feature an
/// armed point aborts the process or makes the enclosing function return `Unavailable`;
/// without the feature it expands to nothing.
macro_rules! fail_point {
    ($name:literal) => {
        #[cfg(feature = "failpoints")]
        {
            if dos_failpoint::hit($name).is_err() {
                return Err($crate::StoreError::Unavailable);
            }
        }
    };
}

/// A trace event of a durable step (refine/trace-spentstore; vocabulary of
/// formal/persistence/SpentStoreDurable.tla). Emitted only with the test-only `trace`
/// feature, while the store's exclusive lock is held; otherwise expands to nothing.
macro_rules! trace_ev {
    ($($arg:tt)*) => {
        #[cfg(feature = "trace")]
        {
            dos_failpoint::trace(format_args!($($arg)*));
        }
    };
}

mod file;
mod fsutil;
mod sqlite;
pub use file::FileSpentStore;
pub use sqlite::SqliteSpentStore;

#[cfg(any(test, feature = "memory"))]
mod memory;
#[cfg(any(test, feature = "memory"))]
pub use memory::MemorySpentStore;

/// Largest accepted token id, in bytes of UTF-8.
pub const MAX_TOKEN_ID_BYTES: usize = 256;

/// Tunables shared by the durable backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreOptions {
    /// How long to wait for the cross-process lock (and sqlite's busy timeout)
    /// before refusing with `Unavailable`.
    pub lock_timeout: Duration,
}

impl Default for StoreOptions {
    fn default() -> Self {
        StoreOptions {
            lock_timeout: Duration::from_secs(5),
        }
    }
}

/// Refuse ids outside the contract: empty or longer than [`MAX_TOKEN_ID_BYTES`].
pub fn validate_token_id(token_id: &str) -> Result<(), StoreError> {
    if token_id.is_empty() || token_id.len() > MAX_TOKEN_ID_BYTES {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

/// How far ahead of the host wall clock a store's high-water mark may be raised (RV4-1's
/// skew; the wall clock is trusted, E-A8). A mark further ahead would refuse every token
/// until the clock caught up. See design/pep-durable-clock.md.
pub const MAX_AHEAD_OF_WALL_MS: i64 = 5 * 60 * 1000;

/// The host wall clock in Unix ms, or `Unavailable` if it cannot be read.
pub(crate) fn wall_ms() -> Result<i64, StoreError> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::Unavailable)?;
    i64::try_from(d.as_millis()).map_err(|_| StoreError::Unavailable)
}

/// `wall + MAX_AHEAD_OF_WALL_MS`, or `Unavailable` if the wall clock cannot be read.
pub(crate) fn wall_ceiling() -> Result<i64, StoreError> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::Unavailable)?;
    let ms = i64::try_from(d.as_millis()).map_err(|_| StoreError::Unavailable)?;
    Ok(ms.saturating_add(MAX_AHEAD_OF_WALL_MS))
}

/// The mark after accepting `now`: `max(mark, now)`. Raising it above the wall ceiling
/// is refused (`Unavailable`), and the mark is then unchanged.
pub(crate) fn raised_mark(mark: Option<i64>, now: i64) -> Result<i64, StoreError> {
    match mark {
        Some(m) if m >= now => Ok(m),
        _ if now > wall_ceiling()? => Err(StoreError::Unavailable),
        _ => Ok(now),
    }
}

/// The mark a `raise_high_water(now)` persists: as [`raised_mark`], but a `now` ahead of
/// the host wall clock is persisted only up to the wall clock. `raise_high_water` runs
/// before any signature check, so its `now` is unauthenticated: a forged request may
/// claim any time up to the ceiling, and that claim must not become a durable mark that
/// refuses honest tokens after a restart (RV46 suspicion). The caller still checks its
/// own request at its own `now`; only the durable record is clamped. A spend
/// (`try_spend_at`, after every check passed) still raises the mark to its full `now`.
pub(crate) fn persisted_mark(mark: Option<i64>, now: i64) -> Result<i64, StoreError> {
    let wall = wall_ms()?;
    if now > wall.saturating_add(MAX_AHEAD_OF_WALL_MS) && mark.is_none_or(|m| m < now) {
        return Err(StoreError::Unavailable);
    }
    raised_mark(mark, now.min(wall))
}
