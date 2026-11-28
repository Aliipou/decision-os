//! File-backed approvals: `<home>/approvals/<id>.json` (format: `dos_ui::approvals`).
//!
//! The proxy writes a `pending` record for an `Ask` and waits. `decision-os approve <id>` or
//! `deny <id>` (or the dashboard, `decision-os ui`) flips the state. An approval is used once:
//! the proxy removes the record when it returns, so the same call needs a new approval next
//! time. A record that nobody resolves expires and is removed. The id is derived from the
//! exact call (server, tool, arguments), so an approval cannot be used for another call.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use dos_exec::{ApprovalOutcome, Approvals, CallRequest, CancelToken};
use dos_ui::approvals::{state, write_pending};

pub struct FileApprovals {
    dir: PathBuf,
    timeout: Duration,
}

impl FileApprovals {
    pub fn new(dir: impl Into<PathBuf>, timeout: Duration) -> Self {
        FileApprovals {
            dir: dir.into(),
            timeout,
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
        let _ = std::fs::remove_file(&path);
        outcome
    }
}
