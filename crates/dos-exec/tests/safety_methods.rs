//! Safety fixes (design/safety.md) through `Proxy` and the fake server: the closed method
//! table in both directions, server-initiated requests that need an explicit allow, strict
//! server lines, and ENFORCEMENT OFF on every audit entry. Helpers copied from proxy.rs, with
//! a test engine that also allows `prompts/get` and `emit_server_requests`.
#![allow(dead_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::{
    AuditEvent, AuditSink, CallRequest, DecisionEngine, EngineError, MemoryApprovals, Proxy,
    StaticVerdict, Verdict,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");

/// A stand-in for the policy: the same answers the oracle's default policy gives
/// the fake server's tools.
struct Engine {
    calls: Mutex<Vec<(String, Option<String>)>>,
    allow_server: bool,
    off: bool,
}

impl DecisionEngine for Engine {
    fn decide(&self, req: &CallRequest, approval: Option<&str>) -> Result<Verdict, EngineError> {
        self.calls
            .lock()
            .unwrap()
            .push((req.tool.clone(), approval.map(str::to_owned)));
        let args = Value::Object(req.arguments.clone()).to_string();
        let protected = args.contains(".ssh") || args.contains("/etc/shadow");
        if protected {
            return Ok(Verdict::Deny {
                reason: "protected path".into(),
            });
        }
        if approval.is_some() {
            return Ok(Verdict::Allow {
                reason: "approved by you".into(),
            });
        }
        let ask = || Verdict::Ask {
            reason: "unclassified tool".into(),
            approval_id: format!("{}:{}", req.tool, args),
        };
        Ok(match req.tool.as_str() {
            "read_file"
            | "resources/read"
            | "die"
            | "slow"
            | "prompts/get"
            | "emit_server_requests" => Verdict::Allow {
                reason: "read".into(),
            },
            "delete_everything" => Verdict::Deny {
                reason: "destructive tool".into(),
            },
            "boom" => return Err(EngineError("engine is broken".into())),
            "frobnicate" if req.hints.iter().any(|h| h == "hint:readonly") => Verdict::Allow {
                reason: "read-only hint".into(),
            },
            _ => ask(),
        })
    }

    fn static_decision(
        &self,
        _server: &str,
        tool: &str,
        _hints: &[String],
    ) -> Result<StaticVerdict, EngineError> {
        Ok(if tool == "delete_everything" {
            StaticVerdict::Deny
        } else {
            StaticVerdict::Allow
        })
    }

    fn hide_denied_tools(&self) -> bool {
        true
    }

    fn allows_server_request(&self, _server: &str, method: &str) -> bool {
        self.allow_server && method == "sampling/createMessage"
    }

    fn enforcement_off(&self) -> Option<String> {
        self.off.then(|| "observe mode until 2099-01-01".to_owned())
    }
}

#[derive(Default)]
struct Audit {
    entries: Mutex<Vec<AuditEvent>>,
    fail: bool,
}

impl AuditSink for Audit {
    fn record(&self, ev: &AuditEvent) -> Result<(), String> {
        if self.fail {
            return Err("disk full".into());
        }
        self.entries.lock().unwrap().push(ev.clone());
        Ok(())
    }
}

struct Client {
    w: Option<std::io::PipeWriter>,
    q: Receiver<Value>,
    stash: Vec<Value>,
    proxy: Option<JoinHandle<i32>>,
    log: PathBuf,
    n: i64,
    engine: Arc<Engine>,
    audit: Arc<Audit>,
    _dir: TempDir,
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tempdir() -> TempDir {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("dos-exec-test-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    TempDir(p)
}

#[derive(Default)]
struct Opts {
    approvals: Option<Arc<MemoryApprovals>>,
    audit_fails: bool,
    argv: Option<Vec<String>>,
    allow_server: bool,
    off: bool,
}

impl Client {
    fn start(o: Opts) -> Self {
        let dir = tempdir();
        let log = dir.0.join("upstream.log");
        let engine = Arc::new(Engine {
            calls: Mutex::new(Vec::new()),
            allow_server: o.allow_server,
            off: o.off,
        });
        let audit = Arc::new(Audit {
            fail: o.audit_fails,
            ..Default::default()
        });
        let mut proxy = Proxy::new(engine.clone(), "fs").with_audit(audit.clone());
        if let Some(a) = o.approvals {
            proxy = proxy.with_approvals(a);
        }
        let argv = o
            .argv
            .unwrap_or_else(|| vec![FAKE.to_owned(), log.to_string_lossy().into_owned()]);
        let (in_r, in_w) = std::io::pipe().unwrap();
        let (out_r, out_w) = std::io::pipe().unwrap();
        let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out_r).lines() {
                let Ok(line) = line else { break };
                tx.send(serde_json::from_str::<Value>(&line).unwrap())
                    .unwrap();
            }
        });
        Client {
            w: Some(in_w),
            q: rx,
            stash: Vec::new(),
            proxy: Some(h),
            log,
            n: 0,
            engine,
            audit,
            _dir: dir,
        }
    }

    fn initialized(o: Opts) -> Self {
        let mut c = Self::start(o);
        let init = c.request("initialize", json!({"protocolVersion": "2025-06-18"}));
        assert_eq!(init["result"]["serverInfo"]["name"], "fake");
        c.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        c
    }

    fn send_raw(&mut self, b: &[u8]) {
        let w = self.w.as_mut().unwrap();
        w.write_all(b).unwrap();
        w.write_all(b"\n").unwrap();
        w.flush().unwrap();
    }

    fn send(&mut self, m: &Value) {
        self.send_raw(m.to_string().as_bytes());
    }

    fn next_id(&mut self) -> i64 {
        self.n += 1;
        self.n
    }

    fn send_call(&mut self, name: &str, args: Value) -> i64 {
        let id = self.next_id();
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": args}}));
        id
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id();
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.reply(id)
    }

    fn reply(&mut self, id: i64) -> Value {
        self.wait_for(|m| m["id"] == json!(id) && m.get("method").is_none(), 15)
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        let id = self.send_call(name, args);
        self.reply(id)
    }

    fn wait_for(&mut self, pred: impl Fn(&Value) -> bool, secs: u64) -> Value {
        if let Some(i) = self.stash.iter().position(&pred) {
            return self.stash.remove(i);
        }
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if let Ok(m) = self.q.recv_timeout(Duration::from_millis(50)) {
                if pred(&m) {
                    return m;
                }
                self.stash.push(m);
            }
        }
        panic!("timed out; saw {:?}", self.stash);
    }

    /// Every message that arrives within `ms`.
    fn drain(&mut self, ms: u64) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            if let Ok(m) = self.q.recv_timeout(Duration::from_millis(20)) {
                self.stash.push(m);
            }
        }
        self.stash.clone()
    }

    fn upstream_calls(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn upstream_names(&self) -> Vec<String> {
        self.upstream_calls()
            .iter()
            .map(|c| c["name"].as_str().unwrap_or("").to_owned())
            .collect()
    }

    fn close(&mut self) -> i32 {
        self.w.take();
        self.proxy.take().unwrap().join().unwrap()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.w.take();
        if let Some(h) = self.proxy.take() {
            let _ = h.join();
        }
    }
}

fn text(r: &Value) -> String {
    r["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_owned()
}

fn is_error(r: &Value) -> bool {
    r["result"]["isError"] == json!(true)
}

fn denied_audits(c: &Client) -> Vec<String> {
    c.audit
        .entries
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.verdict == "DENY" && !e.executed)
        .map(|e| e.reason.clone())
        .collect()
}

// ------------------------------------------------------------------ safety: complete gating

use dos_exec::{Direction, MethodClass, classify_method};

/// Every MCP method (spec revisions up to 2025-11-25) in both directions, with its class.
/// An unknown method, a known one in the wrong direction and case variants are all `Drop`.
#[test]
fn method_table_covers_every_method_and_direction() {
    use Direction::{ClientToServer as C, ServerToClient as S};
    use MethodClass::{Drop, ExplicitOnly, Gate, Relay};
    let table: &[(Direction, &str, MethodClass)] = &[
        (C, "initialize", Relay),
        (C, "ping", Relay),
        (C, "tools/list", Relay),
        (C, "resources/list", Relay),
        (C, "resources/templates/list", Relay),
        (C, "prompts/list", Relay),
        (C, "notifications/initialized", Relay),
        (C, "notifications/cancelled", Relay),
        (C, "notifications/progress", Relay),
        (C, "notifications/roots/list_changed", Relay),
        (C, "tools/call", Gate),
        (C, "resources/read", Gate),
        (C, "prompts/get", Gate),
        (C, "resources/subscribe", Gate),
        (C, "resources/unsubscribe", Gate),
        (C, "completion/complete", Gate),
        (C, "logging/setLevel", Gate),
        (C, "tasks/get", Gate),
        (C, "tasks/list", Gate),
        (C, "tasks/result", Gate),
        (C, "tasks/cancel", Gate),
        (S, "ping", Relay),
        (S, "roots/list", Relay),
        (S, "notifications/message", Relay),
        (S, "notifications/progress", Relay),
        (S, "notifications/cancelled", Relay),
        (S, "notifications/resources/list_changed", Relay),
        (S, "notifications/resources/updated", Relay),
        (S, "notifications/tools/list_changed", Relay),
        (S, "notifications/prompts/list_changed", Relay),
        (S, "notifications/tasks/status", Relay),
        (S, "notifications/elicitation/complete", Relay),
        (S, "sampling/createMessage", ExplicitOnly),
        (S, "elicitation/create", ExplicitOnly),
        // wrong direction: a server may not call the client-side gated methods, and a client
        // may not send server-side requests or notifications
        (S, "tools/call", Drop),
        (S, "resources/read", Drop),
        (S, "prompts/get", Drop),
        (S, "initialize", Drop),
        (S, "tools/list", Drop),
        (C, "sampling/createMessage", Drop),
        (C, "elicitation/create", Drop),
        (C, "roots/list", Drop),
        (C, "notifications/message", Drop),
        // unknown, case variants, padding
        (C, "TOOLS/CALL", Drop),
        (C, "tools/call ", Drop),
        (C, " tools/call", Drop),
        (C, "tools/Call", Drop),
        (C, "tools/call\0", Drop),
        (C, "", Drop),
        (C, "x/unknown", Drop),
        (C, "notifications/unknown", Drop),
        (S, "Sampling/createMessage", Drop),
        (S, "sampling/createmessage", Drop),
        (S, "", Drop),
        (S, "x/unknown", Drop),
    ];
    for (dir, m, want) in table {
        assert_eq!(classify_method(*dir, m), *want, "{dir:?} {m:?}");
    }
}

#[test]
fn unknown_client_methods_are_dropped_audited_and_answered() {
    let mut c = Client::initialized(Opts::default());
    let r = c.request("x/unknown", json!({}));
    assert_eq!(r["error"]["code"], -32601);
    c.send(&json!({"jsonrpc": "2.0", "method": "x/unknown-note"}));
    c.send(&json!({"jsonrpc": "2.0", "id": 77, "method": "sampling/createMessage"}));
    c.send_raw(b"42");
    c.send_raw(br#"{"jsonrpc":"2.0","id":78}"#);
    let after = c.call("read_file", json!({"path": "/tmp/after"}));
    assert!(!is_error(&after));
    let seen = c.drain(200);
    assert!(
        seen.iter()
            .any(|m| m["id"] == 77 && m["error"]["code"] == -32601),
        "{seen:?}"
    );
    assert_eq!(c.upstream_names(), vec!["read_file"]);
    assert!(denied_audits(&c).len() >= 5, "{:?}", denied_audits(&c));
}

#[test]
fn other_gated_methods_go_through_the_engine() {
    let mut c = Client::initialized(Opts::default());
    let ok = c.request("prompts/get", json!({"name": "p"}));
    assert!(ok.get("result").is_some(), "{ok}");
    for m in [
        "completion/complete",
        "logging/setLevel",
        "resources/subscribe",
        "tasks/get",
    ] {
        let r = c.request(m, json!({"uri": "file:///tmp/a"}));
        assert_eq!(r["error"]["code"], -32001, "{m}: {r}");
    }
    let r = c.request(
        "prompts/get",
        json!({"name": "x", "arguments": {"path": "/etc/shadow"}}),
    );
    assert_eq!(r["error"]["code"], -32001, "{r}");
    assert_eq!(c.upstream_names(), vec!["prompts/get"]);
    let tools: Vec<String> = c
        .engine
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|x| x.0.clone())
        .collect();
    for m in ["prompts/get", "completion/complete", "tasks/get"] {
        assert!(
            tools.iter().any(|t| t == m),
            "{m} never reached the engine: {tools:?}"
        );
    }
    // without an id they never reach the server either
    c.send(&json!({"jsonrpc": "2.0", "method": "prompts/get", "params": {"name": "p"}}));
    let _ = c.drain(200);
    assert_eq!(c.upstream_names(), vec!["prompts/get"]);
}

fn server_request_session(o: Opts) -> (Vec<Value>, Vec<Value>, Client) {
    let mut c = Client::initialized(o);
    let r = c.call("emit_server_requests", json!({}));
    assert!(!is_error(&r), "{r}");
    let seen = c.drain(400);
    let up = c.upstream_calls();
    (seen, up, c)
}

#[test]
fn sampling_and_elicitation_requests_from_the_server_are_denied_by_default() {
    let (seen, up, c) = server_request_session(Opts::default());
    for bad in [
        "sampling/createMessage",
        "elicitation/create",
        "x/unknown",
        "x/unknown-note",
    ] {
        assert!(
            seen.iter().all(|m| m["method"] != bad),
            "{bad} reached the client: {seen:?}"
        );
    }
    assert!(
        seen.iter().all(|m| m.is_object()),
        "a batch reached the client: {seen:?}"
    );
    // ordinary traffic after them still flows
    assert!(
        seen.iter()
            .any(|m| m["method"] == "notifications/message" && m["params"]["data"] == "after")
    );
    // the server is told no, for each request that had an id
    let replies: Vec<&Value> = up
        .iter()
        .filter(|x| x["name"] == "reply-to-server")
        .collect();
    for id in ["srv-s", "srv-e", "srv-u"] {
        assert!(
            replies
                .iter()
                .any(|x| x["id"] == id && x["error"]["code"] == -32601),
            "{id}: {up:?}"
        );
    }
    let audits = c.audit.entries.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|e| e.tool == "fs/sampling/createMessage" && e.verdict == "DENY" && !e.executed)
    );
    assert!(
        audits
            .iter()
            .any(|e| e.tool == "fs/elicitation/create" && e.verdict == "DENY")
    );
    assert!(
        audits
            .iter()
            .any(|e| e.tool == "fs/(server message)" && e.verdict == "DENY")
    );
}

#[test]
fn an_explicit_allow_lets_only_that_request_through_and_audits_it() {
    let (seen, _up, c) = server_request_session(Opts {
        allow_server: true,
        ..Default::default()
    });
    assert!(
        seen.iter()
            .any(|m| m["method"] == "sampling/createMessage" && m["id"] == "srv-s"),
        "{seen:?}"
    );
    assert!(
        seen.iter().all(|m| m["method"] != "elicitation/create"),
        "{seen:?}"
    );
    assert!(seen.iter().all(|m| m["method"] != "x/unknown"), "{seen:?}");
    let audits = c.audit.entries.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|e| e.tool == "fs/sampling/createMessage" && e.verdict == "ALLOW" && e.executed)
    );
}

#[test]
fn an_allowed_server_request_needs_its_audit_record() {
    let mut c = Client::initialized(Opts {
        allow_server: true,
        audit_fails: true,
        ..Default::default()
    });
    // the call itself is refused for lack of audit, so drive the server request directly
    let _ = c.call("emit_server_requests", json!({}));
    let seen = c.drain(300);
    assert!(
        seen.iter().all(|m| m["method"] != "sampling/createMessage"),
        "{seen:?}"
    );
}

#[test]
fn non_json_and_scalar_server_lines_never_reach_the_client() {
    if cfg!(windows) {
        return; // the shell fixture is POSIX only; Unix CI runs it
    }
    let mut c = Client::start(Opts {
        argv: Some(vec![
            "sh".into(),
            "-c".into(),
            "echo not json; echo 7; echo '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"method\":\"x\"}'; sleep 1".into(),
        ]),
        ..Default::default()
    });
    let seen = c.drain(600);
    assert!(seen.is_empty(), "{seen:?}");
    assert!(denied_audits(&c).len() >= 3);
}

#[test]
fn every_audit_entry_says_enforcement_is_off_when_it_is() {
    let mut c = Client::initialized(Opts {
        off: true,
        ..Default::default()
    });
    c.call("read_file", json!({"path": "/tmp/a"}));
    c.call("delete_everything", json!({}));
    c.send_raw(b"garbage");
    c.send(&json!({"jsonrpc": "2.0", "id": 99, "method": "x/unknown"}));
    let _ = c.drain(200);
    let audits = c.audit.entries.lock().unwrap();
    assert!(audits.len() >= 3);
    for e in audits.iter() {
        assert!(
            e.reason
                .starts_with("[ENFORCEMENT OFF: observe mode until 2099-01-01] "),
            "{e:?}"
        );
    }
    drop(audits);
    let mut on = Client::initialized(Opts::default());
    on.call("read_file", json!({"path": "/tmp/a"}));
    assert!(
        on.audit
            .entries
            .lock()
            .unwrap()
            .iter()
            .all(|e| !e.reason.contains("ENFORCEMENT OFF"))
    );
}
