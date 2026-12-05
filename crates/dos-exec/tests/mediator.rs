//! The `Mediator` seam: with a mediator, an allowed call reaches the server only through
//! the forward step the mediator calls, with the arguments the mediator passes; a refusal
//! is a JSON-RPC error and nothing is forwarded; the legacy audit entry is not written.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    AuditEvent, AuditSink, CallRequest, DecisionEngine, EngineError, Forward, MediationRefusal,
    Mediator, Proxy, REFUSED_CODE, StaticVerdict, Verdict,
};
use serde_json::{Map, Value, json};
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");

struct AllowAll;
impl DecisionEngine for AllowAll {
    fn decide(&self, req: &CallRequest, _a: Option<&str>) -> Result<Verdict, EngineError> {
        Ok(if req.tool == "delete_everything" {
            Verdict::Deny {
                reason: "never".into(),
            }
        } else {
            Verdict::Allow {
                reason: "ok".into(),
            }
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

#[derive(Default)]
struct Audit(Mutex<Vec<AuditEvent>>);
impl AuditSink for Audit {
    fn record(&self, ev: &AuditEvent) -> Result<(), String> {
        self.0.lock().unwrap().push(ev.clone());
        Ok(())
    }
}

/// Forwards `{"signed": true}` instead of the client's arguments, or refuses `write_file`.
#[derive(Default)]
struct Rewriting {
    calls: AtomicUsize,
}
impl Mediator for Rewriting {
    fn mediate(
        &self,
        req: &CallRequest,
        forward: &mut Forward<'_>,
    ) -> Result<Value, MediationRefusal> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match req.tool.as_str() {
            "write_file" => Err(MediationRefusal::Denied {
                code: "binding_mismatch".into(),
                message: "no".into(),
            }),
            "slow" => Err(MediationRefusal::Indeterminate {
                code: "spent_store_unavailable".into(),
                message: "store".into(),
            }),
            _ => {
                let mut m = Map::new();
                m.insert("signed".into(), Value::Bool(true));
                forward(&m).map_err(|e| MediationRefusal::Indeterminate {
                    code: "effect_failed".into(),
                    message: e,
                })
            }
        }
    }
}

fn session(lines: &[Value]) -> (Vec<Value>, String, Arc<Audit>, Arc<Rewriting>) {
    let dir = std::env::temp_dir().join(format!("dos-exec-mediator-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("upstream.log");
    let audit = Arc::new(Audit::default());
    let med = Arc::new(Rewriting::default());
    let proxy = Proxy::new(Arc::new(AllowAll), "fake")
        .with_audit(audit.clone())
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
    for l in lines {
        writeln!(in_w, "{l}").unwrap();
    }
    drop(in_w);
    h.join().unwrap();
    let replies = reader.join().unwrap();
    let served = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (replies, served, audit, med)
}

fn call(id: i64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": {"path": "/client/args"}}})
}

fn reply(r: &[Value], id: i64) -> Value {
    r.iter()
        .find(|v| v["id"] == json!(id))
        .cloned()
        .unwrap_or_else(|| panic!("no reply {id}: {r:?}"))
}

#[test]
fn allowed_calls_run_only_through_the_mediator_with_its_arguments() {
    let (replies, served, audit, med) = session(&[
        call(1, "read_file"),
        call(2, "write_file"),
        call(3, "delete_everything"),
        call(4, "slow"),
    ]);
    // read_file: forwarded with the mediator's arguments, never the client's.
    assert!(reply(&replies, 1).get("result").is_some(), "{replies:?}");
    assert!(served.contains("\"signed\":true"), "{served}");
    assert!(!served.contains("/client/args"), "{served}");
    // write_file: a mediator refusal is a JSON-RPC error and nothing is forwarded.
    let r2 = reply(&replies, 2);
    assert_eq!(r2["error"]["code"], json!(REFUSED_CODE), "{r2}");
    assert!(
        r2["error"]["message"]
            .as_str()
            .unwrap()
            .contains("binding_mismatch")
    );
    assert!(!served.contains("write_file"), "{served}");
    // An indeterminate refusal is an internal error.
    assert_eq!(reply(&replies, 4)["error"]["code"], json!(-32603));
    // A policy deny never reaches the mediator.
    assert!(reply(&replies, 3)["result"]["isError"] == json!(true));
    assert_eq!(med.calls.load(Ordering::SeqCst), 3);
    // The proxy writes no ALLOW entry of its own when a mediator is set.
    let entries = audit.0.lock().unwrap();
    assert!(entries.iter().all(|e| e.verdict != "ALLOW"), "{entries:?}");
    assert_eq!(entries.len(), 1, "only the policy deny: {entries:?}");
}
