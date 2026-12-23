//! The mediator receives the human approval an `Ask` was released with, so the trusted
//! path's minter can re-ask the policy itself (it never takes "allowed" on the proxy's word).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    CallRequest, DecisionEngine, EngineError, Forward, MediationRefusal, Mediator, MemoryApprovals,
    Proxy, StaticVerdict, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");
const ID: &str = "ask-fixed-1";

/// `write_file` asks; it is allowed only with the approval `ID`.
struct Asks;
impl DecisionEngine for Asks {
    fn decide(&self, req: &CallRequest, a: Option<&str>) -> Result<Verdict, EngineError> {
        Ok(match (req.tool.as_str(), a) {
            ("write_file", Some(ID)) => Verdict::Allow {
                reason: "approved".into(),
            },
            ("write_file", _) => Verdict::Ask {
                reason: "needs you".into(),
                approval_id: ID.into(),
            },
            _ => Verdict::Allow {
                reason: "ok".into(),
            },
        })
    }
    fn static_decision(
        &self,
        _s: &str,
        _t: &str,
        _h: &[String],
    ) -> Result<StaticVerdict, EngineError> {
        Ok(StaticVerdict::Allow)
    }
    fn hide_denied_tools(&self) -> bool {
        false
    }
}

/// Records the approval each call was released with, then forwards.
#[derive(Default)]
struct Recording(Mutex<Vec<(String, Option<String>)>>);
impl Mediator for Recording {
    fn mediate(
        &self,
        req: &CallRequest,
        forward: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        self.mediate_approved(req, None, forward)
    }
    fn mediate_approved(
        &self,
        req: &CallRequest,
        approval: Option<&str>,
        forward: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        self.0
            .lock()
            .unwrap()
            .push((req.tool.clone(), approval.map(str::to_owned)));
        forward(&req.arguments).map_err(|e| MediationRefusal::Indeterminate {
            code: "effect_failed".into(),
            message: e,
        })
    }
}

#[test]
fn an_approved_ask_reaches_the_mediator_with_its_approval_id() {
    let dir = std::env::temp_dir().join(format!("dos-exec-medappr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("upstream.log");
    let approvals = Arc::new(MemoryApprovals::new(Duration::from_secs(20)));
    let med = Arc::new(Recording::default());
    let proxy = Proxy::new(Arc::new(Asks), "fake")
        .with_approvals(approvals.clone())
        .with_mediator(med.clone());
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
    for (id, tool) in [(1, "read_file"), (2, "write_file")] {
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": tool, "arguments": {"path": "/x"}}});
        writeln!(in_w, "{msg}").unwrap();
    }
    // Approve the pending Ask once it appears.
    let start = std::time::Instant::now();
    loop {
        if approvals.resolve(ID, true) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "no pending ask");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Wait for both calls to reach the mediator before closing the client side.
    while med.0.lock().unwrap().len() < 2 {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "calls did not finish"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(200));
    drop(in_w);
    h.join().unwrap();
    let replies = reader.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let mut seen = med.0.lock().unwrap().clone();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("read_file".to_owned(), None),
            ("write_file".to_owned(), Some(ID.to_owned()))
        ],
        "{replies:?}"
    );
}
