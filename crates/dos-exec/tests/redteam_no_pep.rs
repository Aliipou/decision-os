//! D-01 red team (L4-PROXY-BYPASS): the proxy forwards nothing without a PEP admit. With no
//! mediator wired, a call the policy allows, a resource read, and an `Ask` a human approved
//! are all refused, none reaches the upstream, and no `executed: true` entry is written. On
//! the base (rust/integrate 6a0bbc4) `release()` forwarded on the policy verdict alone, so
//! this fails there.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    ApprovalOutcome, Approvals, AuditEvent, AuditSink, CallRequest, CancelToken, DecisionEngine,
    EngineError, Proxy, StaticVerdict, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");

/// Allows everything except `write_file`, which needs a human approval.
struct AllowAll;
impl DecisionEngine for AllowAll {
    fn decide(&self, r: &CallRequest, a: Option<&str>) -> Result<Verdict, EngineError> {
        if r.tool == "write_file" && a.is_none() {
            return Ok(Verdict::Ask {
                reason: "ask".into(),
                approval_id: "ask-1".into(),
            });
        }
        Ok(Verdict::Allow {
            reason: "allowed".into(),
        })
    }
    fn static_decision(
        &self,
        _: &str,
        _: &str,
        _: &[String],
    ) -> Result<StaticVerdict, EngineError> {
        Ok(StaticVerdict::Allow)
    }
    fn hide_denied_tools(&self) -> bool {
        false
    }
}

/// A human who approves every request at once.
struct Yes;
impl Approvals for Yes {
    fn wait(&self, _: &CallRequest, _: &str, _: &str, _: &CancelToken) -> ApprovalOutcome {
        ApprovalOutcome::Approved
    }
}

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEvent>>);
impl AuditSink for Audit {
    fn record(&self, ev: &AuditEvent) -> Result<(), String> {
        self.0.lock().unwrap().push(ev.clone());
        Ok(())
    }
}

#[test]
fn rt_d01_no_call_is_forwarded_without_a_pep_admit() {
    let dir = std::env::temp_dir().join(format!("dos-exec-rt-nopep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("upstream.log");
    let audit = Arc::new(Audit::default());
    // No `with_mediator`: the only way left to forward would be the removed legacy path.
    let proxy = Proxy::new(Arc::new(AllowAll), "fs")
        .with_audit(audit.clone())
        .with_approvals(Arc::new(Yes));
    let argv = vec![FAKE.to_owned(), log.to_string_lossy().into_owned()];
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
    let reader = std::thread::spawn(move || {
        BufReader::new(out_r)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
            .collect::<Vec<_>>()
    });
    for l in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "/x"}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "resources/read",
            "params": {"uri": "file:///x"}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": "/w"}}}),
    ] {
        writeln!(in_w, "{l}").unwrap();
    }
    drop(in_w);
    h.join().unwrap();
    let replies = reader.join().unwrap();
    let served = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(served, "", "reached the upstream without a PEP admit");
    for id in 1..=3 {
        let r = replies
            .iter()
            .find(|v| v["id"] == json!(id))
            .unwrap_or_else(|| panic!("no reply {id}: {replies:?}"));
        assert!(
            r.get("result").is_none() || r["result"]["isError"] == json!(true),
            "{r}"
        );
        assert!(r.to_string().contains("PEP"), "{r}");
    }
    let entries = audit.0.lock().unwrap();
    assert!(entries.iter().all(|e| !e.executed), "{entries:?}");
    assert!(entries.iter().all(|e| e.verdict != "ALLOW"), "{entries:?}");
    assert_eq!(
        entries.iter().filter(|e| e.reason.contains("PEP")).count(),
        3,
        "{entries:?}"
    );
}

/// The only call to `forward` in the proxy is the closure handed to the mediator: there is
/// no second, unmediated call site (the removed legacy `release()` tail had one).
#[test]
fn rt_d01_forward_has_one_call_site_and_it_is_inside_the_mediator() {
    let src = include_str!("../src/proxy.rs");
    let sites: Vec<&str> = src
        .lines()
        .filter(|l| l.contains("self.forward("))
        .collect();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].contains("let mut fwd ="), "{sites:?}");
    let after = src.split("let mut fwd =").nth(1).unwrap();
    let next = after.lines().nth(1).unwrap_or("");
    assert!(
        next.contains("m.mediate_approved(req, approval, &mut fwd)"),
        "{next}"
    );
}
