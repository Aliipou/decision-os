//! FLAKE-01. Deterministic form of `rt_fail_one_approval_releases_one_call` (RT-GW-02).
//!
//! The red-team test sleeps 300 ms and then approves. The approval succeeds only on a
//! record already `pending` on disk, so when the first waiter's write (create, sync,
//! rename) takes longer than the sleep, `resolve` returns `None` and the test fails although
//! the product is right. Here every step waits for the state it needs, with no fixed
//! sleep: the first waiter's record is pending, the second waiter has either returned or
//! put its own record on disk, and only then the human approves once.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use dos_exec::{ApprovalOutcome, Approvals, CallRequest, CancelToken};
use dos_gateway::FileApprovals;

const ID: &str = "ask-0123456789abcdef";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-gw-once-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req() -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: "write_file".into(),
        arguments: serde_json::Map::new(),
        hints: vec!["hint:readonly".into()],
    }
}

/// Reason of the pending record for `ID`, if one is on disk.
fn pending_reason(dir: &Path) -> Option<String> {
    dos_ui::approvals::pending(dir)
        .into_iter()
        .find(|p| p.id == ID)
        .map(|p| p.reason)
}

/// Polls `done` until it holds; panics after 30 s (a hang, not a timing assumption).
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn waiter(fa: &Arc<FileApprovals>, reason: &'static str) -> JoinHandle<ApprovalOutcome> {
    let fa = fa.clone();
    std::thread::spawn(move || fa.wait(&req(), ID, reason, &CancelToken::new()))
}

#[test]
fn one_approval_releases_exactly_one_of_two_identical_waits() {
    for round in 0..15 {
        let dir = tmpdir(&format!("r{round}"));
        // Long enough that nothing expires while the test sets up, however slow the disk.
        let fa = Arc::new(FileApprovals::new(&dir, Duration::from_secs(120)));

        let a = waiter(&fa, "first");
        wait_until("first wait's record is pending", || {
            pending_reason(&dir).as_deref() == Some("first")
        });

        let b = waiter(&fa, "second");
        wait_until("second wait returned or wrote its record", || {
            b.is_finished() || pending_reason(&dir).as_deref() == Some("second")
        });
        // A second wait that put its own record over the first one's shares the first's
        // approval: that is the finding itself, whatever the approval count says next.
        assert_ne!(
            pending_reason(&dir).as_deref(),
            Some("second"),
            "round {round}: a second identical wait shares the first one's approval record"
        );

        assert!(
            dos_ui::approvals::resolve(&dir, ID, true).is_some(),
            "round {round}: the pending approval could not be resolved"
        );
        let outcomes = [a.join().unwrap(), b.join().unwrap()];
        let approved = outcomes
            .iter()
            .filter(|o| **o == ApprovalOutcome::Approved)
            .count();
        assert_eq!(
            approved, 1,
            "round {round}: one approval released {approved} calls: {outcomes:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
