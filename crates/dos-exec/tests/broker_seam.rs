//! The effect-broker seam of the proxy (`design/broker.md` section 3.2): after an `Allow`, a
//! call the broker knows is executed by the broker and never forwarded; a broker refusal is
//! never forwarded either; an unknown effect is forwarded and audited `unknown_effect`. Every
//! release is audited with its effect before it happens.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    AuditEvent, AuditSink, Brokered, CallRequest, DecisionEngine, EffectBroker, EffectNote,
    EngineError, Proxy, StaticVerdict, UNKNOWN_EFFECT, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");

struct AllowAllButDelete;

impl DecisionEngine for AllowAllButDelete {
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
    fn static_decision(&self, _: &str, _: &str, _: &[String]) -> Result<StaticVerdict, EngineError> {
        Ok(StaticVerdict::Allow)
    }
    fn hide_denied_tools(&self) -> bool {
        false
    }
}

/// Brokers `write_file` (and refuses it for `path == "bad"`, fails it for `path == "fail"`),
/// refuses `delete_everything` if ever asked, knows nothing about the rest.
#[derive(Default)]
struct FakeBroker {
    runs: Arc<AtomicUsize>,
    prepared: Mutex<Vec<String>>,
}

impl EffectBroker for FakeBroker {
    fn prepare(&self, req: &CallRequest) -> Brokered {
        self.prepared.lock().unwrap().push(req.tool.clone());
        let note = EffectNote {
            effect: "fs.write".into(),
            resources: vec![format!(
                "fs:files:{}",
                req.arguments.get("path").and_then(Value::as_str).unwrap_or("")
            )],
        };
        match req.tool.as_str() {
            "write_file" => match req.arguments.get("path").and_then(Value::as_str) {
                Some("bad") => Brokered::Refuse {
                    note,
                    reason: "path escapes the root".into(),
                },
                Some("fail") => Brokered::Run {
                    note,
                    run: Box::new(|| Err("disk on fire".into())),
                },
                _ => {
                    let runs = Arc::clone(&self.runs);
                    Brokered::Run {
                        note,
                        run: Box::new(move || {
                            runs.fetch_add(1, Ordering::SeqCst);
                            Ok(json!({"content": [{"type": "text", "text": "wrote 3 bytes"}], "isError": false}))
                        }),
                    }
                }
            },
            _ => Brokered::Unknown,
        }
    }
}

#[derive(Default)]
struct Audit {
    entries: Mutex<Vec<(AuditEvent, Option<EffectNote>)>>,
    fail_effect: bool,
}

impl AuditSink for Audit {
    fn record(&self, ev: &AuditEvent) -> Result<(), String> {
        self.entries.lock().unwrap().push((ev.clone(), None));
        Ok(())
    }
    fn record_effect(&self, ev: &AuditEvent, note: &EffectNote) -> Result<(), String> {
        if self.fail_effect {
            return Err("disk full".into());
        }
        self.entries
            .lock()
            .unwrap()
            .push((ev.clone(), Some(note.clone())));
        Ok(())
    }
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-exec-broker-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn call(id: i64, tool: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": args}})
}

fn session(proxy: Proxy, log: &std::path::Path, lines: &[Value]) -> Vec<Value> {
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
    in_w.flush().unwrap();
    drop(in_w);
    h.join().unwrap();
    reader.join().unwrap()
}

fn reply(replies: &[Value], id: i64) -> &Value {
    replies
        .iter()
        .find(|v| v["id"] == json!(id))
        .unwrap_or_else(|| panic!("no reply for {id}: {replies:?}"))
}

fn served(log: &std::path::Path) -> String {
    std::fs::read_to_string(log).unwrap_or_default()
}

#[test]
fn brokered_calls_run_in_the_broker_and_never_reach_the_server() {
    let d = tmp("run");
    let log = d.join("up.log");
    let broker = Arc::new(FakeBroker::default());
    let audit = Arc::new(Audit::default());
    let proxy = Proxy::new(Arc::new(AllowAllButDelete), "files")
        .with_audit(audit.clone())
        .with_broker(broker.clone());
    let replies = session(
        proxy,
        &log,
        &[
            call(1, "write_file", json!({"path": "a.txt", "content": "abc"})),
            call(2, "write_file", json!({"path": "bad", "content": "x"})),
            call(3, "write_file", json!({"path": "fail", "content": "x"})),
            call(4, "read_file", json!({"path": "a.txt"})),
            call(5, "delete_everything", json!({})),
        ],
    );
    // 1: run by the broker, MCP result shape, id preserved.
    let r1 = reply(&replies, 1);
    assert_eq!(r1["jsonrpc"], "2.0");
    assert_eq!(r1["result"]["isError"], json!(false), "{r1}");
    assert_eq!(r1["result"]["content"][0]["text"], "wrote 3 bytes");
    // 2 and 3: refused / failed, as MCP tool errors.
    assert_eq!(reply(&replies, 2)["result"]["isError"], json!(true));
    assert!(
        reply(&replies, 2)["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("path escapes the root")
    );
    assert_eq!(reply(&replies, 3)["result"]["isError"], json!(true));
    // 4: unknown effect: forwarded to the server.
    assert!(reply(&replies, 4).get("result").is_some());
    // 5: denied by the decision: the broker is never even consulted.
    assert_eq!(reply(&replies, 5)["result"]["isError"], json!(true));
    assert!(
        !broker
            .prepared
            .lock()
            .unwrap()
            .contains(&"delete_everything".to_owned())
    );

    let up = served(&log);
    assert!(!up.contains("write_file"), "a brokered tool reached the server: {up}");
    assert!(up.contains("read_file"), "{up}");
    assert_eq!(broker.runs.load(Ordering::SeqCst), 1);

    let entries = audit.entries.lock().unwrap();
    let with = |tool: &str| -> Vec<(AuditEvent, Option<EffectNote>)> {
        entries
            .iter()
            .filter(|(e, _)| e.tool == format!("files/{tool}"))
            .cloned()
            .collect()
    };
    // The brokered write: ALLOW executed, with its effect and resource ids.
    let w = with("write_file");
    assert!(w.iter().any(|(e, n)| e.verdict == "ALLOW"
        && e.executed
        && n.as_ref().is_some_and(|n| n.effect == "fs.write"
            && n.resources == vec!["fs:files:a.txt".to_owned()])));
    // The refused one: DENY, not executed, with its effect.
    assert!(w.iter().any(|(e, n)| e.verdict == "DENY"
        && !e.executed
        && e.reason.contains("path escapes the root")
        && n.as_ref().is_some_and(|n| n.resources == vec!["fs:files:bad".to_owned()])));
    // The failed one: ALLOW before the effect, then a DENY recording the failure.
    assert!(w.iter().any(|(e, n)| e.verdict == "DENY"
        && !e.executed
        && e.reason.contains("disk on fire")
        && n.is_some()));
    // The forwarded one: marked unknown_effect.
    let r = with("read_file");
    assert!(r.iter().any(|(e, n)| e.verdict == "ALLOW"
        && e.executed
        && n.as_ref()
            .is_some_and(|n| n.effect == UNKNOWN_EFFECT && n.resources.is_empty())));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn without_a_broker_every_forwarded_call_is_audited_unknown_effect() {
    let d = tmp("nobroker");
    let log = d.join("up.log");
    let audit = Arc::new(Audit::default());
    let proxy = Proxy::new(Arc::new(AllowAllButDelete), "files").with_audit(audit.clone());
    let replies = session(proxy, &log, &[call(1, "write_file", json!({"path": "a"}))]);
    assert!(reply(&replies, 1).get("result").is_some());
    assert!(served(&log).contains("write_file"));
    let entries = audit.entries.lock().unwrap();
    assert!(entries.iter().any(|(e, n)| e.verdict == "ALLOW"
        && n.as_ref().is_some_and(|n| n.effect == UNKNOWN_EFFECT)));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_audit_failure_refuses_the_brokered_effect() {
    let d = tmp("auditfail");
    let log = d.join("up.log");
    let broker = Arc::new(FakeBroker::default());
    let audit = Arc::new(Audit {
        fail_effect: true,
        ..Default::default()
    });
    let proxy = Proxy::new(Arc::new(AllowAllButDelete), "files")
        .with_audit(audit)
        .with_broker(broker.clone());
    let replies = session(
        proxy,
        &log,
        &[
            call(1, "write_file", json!({"path": "a.txt"})),
            call(2, "read_file", json!({"path": "a.txt"})),
        ],
    );
    assert_eq!(reply(&replies, 1)["result"]["isError"], json!(true));
    assert_eq!(reply(&replies, 2)["result"]["isError"], json!(true));
    // prepare ran, but nothing was executed and nothing forwarded.
    assert_eq!(broker.runs.load(Ordering::SeqCst), 0);
    assert!(!broker.prepared.lock().unwrap().is_empty());
    let up = served(&log);
    assert!(!up.contains("write_file") && !up.contains("read_file"), "{up}");
    let _ = std::fs::remove_dir_all(&d);
}
