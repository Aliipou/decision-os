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
use dos_ui::approvals::{state, write_pending};

pub struct FileApprovals {
    dir: PathBuf,
    timeout: Duration,
    /// Ids with a wait in progress in this process: a second wait for the same id is refused
    /// (`Unavailable`) so two calls never share one record and one approval releases one call.
    in_flight: Mutex<HashSet<String>>,
    /// Leave an approved record in place for the trusted path's minter, which checks it,
    /// spends its id once and removes it. Off (the legacy path): removed on return.
    keep_approved: bool,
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
            keep_approved: false,
        }
    }

    /// Keep approved records for the trusted path (see the field).
    pub fn keeping_approved(mut self) -> Self {
        self.keep_approved = true;
        self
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
                // Any other state: nobody can resolve it any more.
                Some(_) => break ApprovalOutcome::Unavailable,
                // Removed: nobody can resolve it any more. Present but unreadable for a
                // moment (on Windows a scanner or the resolver's rename can hold it): keep
                // waiting; only an `approved` state ever releases the call, and the deadline
                // still applies.
                None => {
                    let gone = std::fs::symlink_metadata(&path)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
                    if gone {
                        break ApprovalOutcome::Unavailable;
                    }
                }
            }
            if cancel.is_cancelled() {
                break ApprovalOutcome::Cancelled;
            }
            if Instant::now() >= deadline {
                break ApprovalOutcome::Expired;
            }
            cancel.wait_timeout(Duration::from_millis(50));
        };
        if !(self.keep_approved && outcome == ApprovalOutcome::Approved) {
            let _ = std::fs::remove_file(&path);
        }
        outcome
    }
}
