//! The RT-GW-02 property (one human approval releases at most one call) without a fixed
//! sleep: `redteam_gateway::rt_fail_one_approval_releases_one_call` sleeps 300 ms and then
//! resolves, and under load the waiting thread has not written its record yet, so `resolve`
//! finds nothing (see ESCALATION.md E-AR1). Here the resolver polls (bounded) until the
//! record exists. Plus: a resolve that races the end of a wait is either honoured by that
//! wait or refused, never reported as success for a call that was given up.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dos_exec::{ApprovalOutcome, Approvals, CallRequest, CancelToken};
use dos_gateway::FileApprovals;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-ar-gw-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn req(tool: &str) -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments: serde_json::Map::new(),
        hints: vec!["hint:readonly".into()],
    }
}

/// Polls until a pending record for `id` is listed, at most 10 s.
fn wait_listed(dir: &Path, id: &str) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if dos_ui::approvals::pending(dir).iter().any(|p| p.id == id) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn one_approval_releases_at_most_one_call_polling() {
    for round in 0..15 {
        let dir = tmpdir(&format!("appr{round}"));
        let fa = Arc::new(FileApprovals::new(&dir, Duration::from_secs(20)));
        let id = "ask-0123456789abcdef";
        let approved = Arc::new(AtomicUsize::new(0));
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let (fa, approved) = (fa.clone(), approved.clone());
                std::thread::spawn(move || {
                    let r = fa.wait(&req("write_file"), id, "ask", &CancelToken::new());
                    if r == ApprovalOutcome::Approved {
                        approved.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        assert!(
            wait_listed(&dir, id),
            "round {round}: no pending record in 10 s"
        );
        assert!(
            dos_ui::approvals::resolve(&dir, id, true).is_some(),
            "round {round}: resolve of a listed pending record failed"
        );
        // A second resolution of the same approval is refused.
        assert!(dos_ui::approvals::resolve(&dir, id, true).is_none());
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(
            approved.load(Ordering::SeqCst),
            1,
            "round {round}: one approval must release exactly one call"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A resolver hammers the record while the wait expires. If `resolve` reported success,
/// the wait must have returned that decision; otherwise it expired. A resolve that
/// succeeds after the wait returned is impossible (the record is gone), and no record is
/// left behind.
#[test]
fn a_resolve_racing_expiry_is_honoured_or_refused() {
    let mut mismatches = Vec::new();
    for round in 0..40 {
        let dir = tmpdir(&format!("exp{round}"));
        let fa = Arc::new(FileApprovals::new(&dir, Duration::from_millis(150)));
        let id = "ask-feedc0de";
        let outcome = Arc::new(Mutex::new(None));
        let h = {
            let (fa, outcome) = (fa.clone(), outcome.clone());
            std::thread::spawn(move || {
                let r = fa.wait(&req("write_file"), id, "ask", &CancelToken::new());
                *outcome.lock().unwrap() = Some(r);
            })
        };
        assert!(wait_listed(&dir, id), "round {round}");
        // Resolve close to the deadline, varying the offset across rounds.
        std::thread::sleep(Duration::from_millis(100 + (round % 10) * 10));
        let resolved = dos_ui::approvals::resolve(&dir, id, round % 2 == 0).is_some();
        h.join().unwrap();
        let got = outcome.lock().unwrap().unwrap();
        let ok = match (resolved, got) {
            (true, ApprovalOutcome::Approved) => round % 2 == 0,
            (true, ApprovalOutcome::Denied) => round % 2 == 1,
            (false, ApprovalOutcome::Expired) => true,
            _ => false,
        };
        if !ok {
            mismatches.push((round, resolved, got));
        }
        assert!(
            dos_ui::approvals::pending(&dir).is_empty()
                && !dos_ui::approvals::record_path(&dir, id).unwrap().exists(),
            "round {round}: record left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(
        mismatches.is_empty(),
        "resolve/outcome mismatches: {mismatches:?}"
    );
}
