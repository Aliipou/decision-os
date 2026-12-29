//! Bound on pending Asks (RT-GW-03): Asks over the bound are denied at once, audited, and
//! allowed calls are still answered.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    ApprovalOutcome, Approvals, CallRequest, CancelToken, DecisionEngine, EngineError, Forward,
    MediationRefusal, Mediator, Proxy, StaticVerdict, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct E;
impl DecisionEngine for E {
    fn decide(&self, r: &CallRequest, a: Option<&str>) -> Result<Verdict, EngineError> {
        if r.tool == "write_file" && a.is_none() {
            return Ok(Verdict::Ask {
                reason: "ask".into(),
                approval_id: "x".into(),
            });
        }
        Ok(Verdict::Allow {
            reason: "ok".into(),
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
/// Since D-01 an allowed call is forwarded only through a mediator (the PEP); this one
/// forwards the client's arguments once.
struct Pass;
impl Mediator for Pass {
    fn mediate(&self, r: &CallRequest, f: &mut Forward<'_>) -> Result<Value, MediationRefusal> {
        f(&r.arguments).map_err(|e| MediationRefusal::Indeterminate {
            code: "effect_failed".into(),
            message: e,
        })
    }
}
struct Hang;
impl Approvals for Hang {
    fn wait(&self, _: &CallRequest, _: &str, _: &str, c: &CancelToken) -> ApprovalOutcome {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end && !c.is_cancelled() {
            c.wait_timeout(Duration::from_millis(50));
        }
        ApprovalOutcome::Expired
    }
}

#[test]
fn asks_over_the_bound_are_denied_and_allowed_calls_still_run() {
    let proxy = Proxy::new(Arc::new(E), "fs")
        .with_approvals(Arc::new(Hang))
        .with_mediator(Arc::new(Pass))
        .with_max_pending_asks(3);
    let argv = vec![env!("CARGO_BIN_EXE_dos-exec-fake-mcp").to_owned()];
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for l in BufReader::new(out_r).lines() {
            let Ok(l) = l else { break };
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                s2.lock().unwrap().push(v);
            }
        }
    });
    for i in 0..5 {
        let m = json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"write_file","arguments":{"n":i}}});
        writeln!(in_w, "{m}").unwrap();
    }
    let m = json!({"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"read_file","arguments":{}}});
    writeln!(in_w, "{m}").unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    let ids = |s: &Mutex<Vec<Value>>| -> Vec<Value> {
        s.lock().unwrap().iter().map(|v| v["id"].clone()).collect()
    };
    // two refused for the bound (ids 3 and 4 or any two of 0..5) plus the allowed read
    while ids(&seen).len() < 3 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(in_w);
    let _ = h.join();
    let got = seen.lock().unwrap().clone();
    assert!(got.iter().any(|v| v["id"] == json!(100)), "{got:?}");
    let refused = got
        .iter()
        .filter(|v| v["result"]["isError"] == json!(true))
        .filter(|v| v.to_string().contains("too many approvals"))
        .count();
    assert!(refused >= 2, "{got:?}");
}
