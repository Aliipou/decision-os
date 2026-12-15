//! File-backed approvals: `<home>/approvals/<id>.json` (format: `dos_ui::approvals`).
//!
//! The proxy writes a `pending` record for an `Ask` and waits. `decision-os approve <id>` or
//! `deny <id>` (or the dashboard, `decision-os ui`) flips the state. An approval is used once:
//! the proxy removes the record when it returns, so the same call needs a new approval next
//! time. A record that nobody resolves expires and is removed. Every pending Ask has its own id
//! (`ask-<call tag>-<nonce>`), so one approval releases exactly one call.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use dos_exec::{ApprovalOutcome, Approvals, CallRequest, CancelToken};
use dos_ui::approvals::{finish, state, write_pending};

pub struct FileApprovals {
    dir: PathBuf,
    timeout: Duration,
    /// Ids with a wait in progress in this process: a second wait for the same id is refused
    /// (`Unavailable`) so two calls never share one record and one approval releases one call.
    in_flight: Mutex<HashSet<String>>,
}

struct InFlight<'a>(&'a Mutex<HashSet<String>>, String);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.1);
    }
}

impl FileApprovals {
    pub fn new(dir: impl Into<PathBuf>, timeout: Duration) -> Self {
        FileApprovals {
            dir: dir.into(),
            timeout,
            in_flight: Mutex::new(HashSet::new()),
        }
    }
}

impl Approvals for FileApprovals {
    fn wait(
        &self,
        req: &CallRequest,
        approval_id: &str,
        reason: &str,
        cancel: &CancelToken,
    ) -> ApprovalOutcome {
        let fresh = self
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(approval_id.to_owned());
        if !fresh {
            return ApprovalOutcome::Unavailable;
        }
        let _slot = InFlight(&self.in_flight, approval_id.to_owned());
        // A stale record from an earlier run is replaced: only this wait's decision counts.
        // An invalid id or an unwritable directory makes approval unavailable (refused).
        let Ok(path) = write_pending(&self.dir, approval_id, &req.server, &req.tool, reason) else {
            return ApprovalOutcome::Unavailable;
        };
        let deadline = Instant::now() + self.timeout;
        let outcome = loop {
            match state(&path).as_deref() {
                Some("approved") => break ApprovalOutcome::Approved,
                Some("denied") => break ApprovalOutcome::Denied,
                Some("pending") => {}
                // Removed or unreadable: nobody can resolve it any more.
                _ => break ApprovalOutcome::Unavailable,
            }
            if cancel.is_cancelled() {
                break ApprovalOutcome::Cancelled;
            }
            if Instant::now() >= deadline {
                break ApprovalOutcome::Expired;
            }
            cancel.wait_timeout(Duration::from_millis(50));
        };
        // Remove the record under the approvals lock. A resolve that finished after the last
        // poll but before this point told the human it worked: honour its decision rather
        // than reporting Expired for an answered request. A resolve after this point finds
        // no record and fails. Cancellation and an unreadable record keep their outcome.
        let last = finish(&self.dir, approval_id);
        match (outcome, last.as_deref()) {
            (ApprovalOutcome::Expired, Some("approved")) => ApprovalOutcome::Approved,
            (ApprovalOutcome::Expired, Some("denied")) => ApprovalOutcome::Denied,
            (o, _) => o,
        }
    }
}
