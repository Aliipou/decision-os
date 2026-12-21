//! A per-call work and time budget for the self-protection check. Every expensive step
//! (normalising, a brace-expansion node, a glob comparison, a file-system lookup, a chain
//! step) spends from it. Once it is spent the check stops early and the call is denied: an
//! input that cannot be checked in bounded time is refused, never allowed.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Most paths remembered by [`canonical`] in one call.
const MAX_MEMO: usize = 1 << 16;

/// Steps one call may take.
pub(crate) const MAX_STEPS: u64 = 4_000_000;
/// Wall-clock time one call may take (file-system lookups can be slow).
pub(crate) const MAX_TIME: Duration = Duration::from_secs(2);

thread_local! {
    static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
    static SPENT_OUT: Cell<bool> = const { Cell::new(false) };
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static TICKS: Cell<u32> = const { Cell::new(0) };
    static MEMO: RefCell<HashMap<PathBuf, Option<PathBuf>>> = RefCell::new(HashMap::new());
}

/// `std::fs::canonicalize` remembered for the rest of the call: many arguments joined to the
/// same directories look up the same ancestors once. A path whose parent was found missing is
/// missing too, without a lookup. Each lookup spends from the budget; `None` once it is spent.
pub(crate) fn canonical(p: &Path) -> Option<PathBuf> {
    if let Some(hit) = MEMO.with(|m| m.borrow().get(p).cloned()) {
        return hit;
    }
    let parent_missing = p
        .parent()
        .filter(|q| !q.as_os_str().is_empty())
        .is_some_and(|q| MEMO.with(|m| matches!(m.borrow().get(q), Some(None))));
    let r = if parent_missing {
        None
    } else {
        if !spend(4) {
            return None;
        }
        std::fs::canonicalize(p).ok()
    };
    MEMO.with(|m| {
        let mut m = m.borrow_mut();
        if m.len() < MAX_MEMO {
            m.insert(p.to_path_buf(), r.clone());
        }
    });
    r
}

/// Starts the budget for one call (resets any earlier state on this thread).
pub(crate) fn start() {
    LEFT.with(|l| l.set(MAX_STEPS));
    SPENT_OUT.with(|s| s.set(false));
    DEADLINE.with(|d| d.set(Instant::now().checked_add(MAX_TIME)));
    TICKS.with(|t| t.set(0));
    MEMO.with(|m| m.borrow_mut().clear());
}

/// Ends the call's budget: later work on this thread is unbounded again (used outside
/// `check`, for example while adding roots).
pub(crate) fn stop() {
    LEFT.with(|l| l.set(u64::MAX));
    SPENT_OUT.with(|s| s.set(false));
    DEADLINE.with(|d| d.set(None));
    MEMO.with(|m| m.borrow_mut().clear());
}

/// Spends `n` steps. `false` once the budget is exhausted (steps or time).
pub(crate) fn spend(n: u64) -> bool {
    if exhausted() {
        return false;
    }
    let ok = LEFT.with(|l| match l.get().checked_sub(n) {
        Some(v) => {
            l.set(v);
            true
        }
        None => {
            l.set(0);
            false
        }
    });
    // The clock is read every 256 calls, not on every step.
    let late = TICKS.with(|t| {
        let k = t.get().wrapping_add(1);
        t.set(k);
        k % 256 == 0 && DEADLINE.with(|d| d.get().is_some_and(|d| Instant::now() > d))
    });
    if !ok || late {
        SPENT_OUT.with(|s| s.set(true));
        return false;
    }
    true
}

/// Steps for work proportional to `len` bytes.
pub(crate) fn spend_len(len: usize) -> bool {
    spend(1 + u64::try_from(len / 256).unwrap_or(u64::MAX))
}

/// Whether the current call's budget is spent.
pub(crate) fn exhausted() -> bool {
    SPENT_OUT.with(Cell::get)
}
