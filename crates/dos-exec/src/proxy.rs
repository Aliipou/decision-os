//! The stdio MCP proxy. Port of `gateway/mcp_proxy.py` plus the govern flow of
//! `gateway/engine.py`. See `design/executor.md`.
//!
//! ```text
//! MCP client  <-- stdio -->  dos-exec  <-- stdio -->  governed server
//! ```
//!
//! Everything is relayed unchanged except `tools/call` and `resources/read`
//! requests, which run only after the decision engine allows them, and
//! `tools/list` replies, whose hints are remembered and whose hard-denied tools
//! are removed.

use crate::approvals::NonInteractive;
use crate::decision::{
    ApprovalOutcome, Approvals, AuditEvent, AuditSink, CallRequest, CancelToken, DecisionEngine,
    NoAudit, StaticVerdict, Verdict,
};
use crate::launch::{resolve_argv, slug};
use crate::strict;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

pub const BLOCK_HINT: &str = "The user can review this in the Decision OS dashboard (`decision-os ui`) \
or change ~/.decision-os/policy.toml.";

/// Which way a JSON-RPC message travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

/// What the proxy does with a method (design/safety.md, "Method table").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodClass {
    /// Protocol plumbing with no effect: relayed.
    Relay,
    /// The decision engine decides (the method name is the tool name); audited.
    Gate,
    /// A server asking the client to act: denied unless a policy rule explicitly allows it.
    ExplicitOnly,
    /// Not in the table: dropped and audited (an error reply if it had an id).
    Drop,
}

const C2S_RELAY: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
];
const C2S_GATE: &[&str] = &[
    "tools/call",
    "resources/read",
    "prompts/get",
    "resources/subscribe",
    "resources/unsubscribe",
    "completion/complete",
    "logging/setLevel",
    "tasks/get",
    "tasks/list",
    "tasks/result",
    "tasks/cancel",
];
const S2C_RELAY: &[&str] = &[
    "ping",
    "roots/list",
    "notifications/message",
    "notifications/progress",
    "notifications/cancelled",
    "notifications/resources/list_changed",
    "notifications/resources/updated",
    "notifications/tools/list_changed",
    "notifications/prompts/list_changed",
    "notifications/tasks/status",
    "notifications/elicitation/complete",
];
const S2C_EXPLICIT: &[&str] = &["sampling/createMessage", "elicitation/create"];

/// The class of `method` in `dir`. Exact match only: anything else is [`MethodClass::Drop`].
pub fn classify_method(dir: Direction, method: &str) -> MethodClass {
    let (relay, gate, explicit): (&[&str], &[&str], &[&str]) = match dir {
        Direction::ClientToServer => (C2S_RELAY, C2S_GATE, &[]),
        Direction::ServerToClient => (S2C_RELAY, &[], S2C_EXPLICIT),
    };
    if relay.contains(&method) {
        MethodClass::Relay
    } else if gate.contains(&method) {
        MethodClass::Gate
    } else if explicit.contains(&method) {
        MethodClass::ExplicitOnly
    } else {
        MethodClass::Drop
    }
}

/// Longest client line read (16 MiB). A longer line (no newline within the cap) is dropped,
/// audited, and the client side is closed: the proxy never buffers more than this per line.
pub const MAX_CLIENT_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Default bound on `Ask` calls waiting for a human at once. They wait on their own threads, so
/// they never occupy the call workers that decide Allow/Deny and relay allowed calls. An Ask
/// over the bound is denied at once (audited), not queued.
pub const DEFAULT_MAX_PENDING_ASKS: usize = 64;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn method(m: &Value) -> Option<&str> {
    m.get("method").and_then(Value::as_str)
}

fn is_gated(m: &Value) -> bool {
    method(m).is_some_and(|x| classify_method(Direction::ClientToServer, x) == MethodClass::Gate)
}

/// A JSON-RPC request or notification (string `method`) or response (`result` or `error`, no
/// `method`). Anything else in a batch (nested array, scalar, other object) is not forwarded.
fn is_plain_message(m: &Value) -> bool {
    let Some(o) = m.as_object() else {
        return false;
    };
    match o.get("method") {
        Some(x) => x.is_string(),
        None => o.contains_key("result") || o.contains_key("error"),
    }
}

fn has_id(m: &Value) -> bool {
    m.as_object().is_some_and(|o| o.contains_key("id"))
}

/// Oracle `tool_hints`.
pub fn tool_hints(tool: &Value) -> Vec<String> {
    let Some(ann) = tool.get("annotations").and_then(Value::as_object) else {
        return Vec::new();
    };
    let yes = |k: &str| ann.get(k) == Some(&Value::Bool(true));
    let mut out = Vec::new();
    if yes("readOnlyHint") {
        out.push("hint:readonly".to_owned());
    }
    if yes("destructiveHint") && !yes("readOnlyHint") {
        out.push("hint:destructive".to_owned());
    }
    if yes("openWorldHint") {
        out.push("hint:openworld".to_owned());
    }
    out
}

/// The executor: a decision engine, a way to ask a human, and an audit sink.
pub struct Proxy {
    engine: Arc<dyn DecisionEngine>,
    approvals: Arc<dyn Approvals>,
    audit: Arc<dyn AuditSink>,
    server: String,
    max_parallel_calls: usize,
    max_pending_asks: usize,
}

impl Proxy {
    /// Non-interactive (every `Ask` refused) and no audit until wired.
    pub fn new(engine: Arc<dyn DecisionEngine>, server: &str) -> Self {
        Self {
            engine,
            approvals: Arc::new(NonInteractive),
            audit: Arc::new(NoAudit),
            server: slug(server),
            max_parallel_calls: 8,
            max_pending_asks: DEFAULT_MAX_PENDING_ASKS,
        }
    }

    pub fn with_approvals(mut self, a: Arc<dyn Approvals>) -> Self {
        self.approvals = a;
        self
    }

    pub fn with_audit(mut self, a: Arc<dyn AuditSink>) -> Self {
        self.audit = a;
        self
    }

    pub fn with_max_parallel_calls(mut self, n: usize) -> Self {
        self.max_parallel_calls = n.max(1);
        self
    }

    /// Bound on `Ask` calls waiting for approval at once (default 64); more are denied.
    pub fn with_max_pending_asks(mut self, n: usize) -> Self {
        self.max_pending_asks = n.max(1);
        self
    }

    /// Proxy the process's own stdin/stdout.
    pub fn run_stdio(&self, argv: &[String]) -> i32 {
        self.run(argv, std::io::stdin(), std::io::stdout())
    }

    /// Launch `argv` and proxy `client_in`/`client_out` to it until either side
    /// closes. Returns the server's exit code, 127 if it cannot start, 2 on a bad command.
    pub fn run<R, W>(&self, argv: &[String], client_in: R, client_out: W) -> i32
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let argv = match resolve_argv(argv) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("decision-os: {e}");
                return 2;
            }
        };
        let Some((prog, args)) = argv.split_first() else {
            return 2;
        };
        let mut child = match Command::new(prog)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("decision-os: cannot start MCP server {argv:?}: {e}");
                return 127;
            }
        };
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            eprintln!("decision-os: cannot start MCP server {argv:?}: no pipes");
            let _ = child.kill();
            let _ = child.wait();
            return 127;
        };

        let (job_tx, job_rx) = channel::<Value>();
        let inner = Arc::new(Inner {
            engine: Arc::clone(&self.engine),
            approvals: Arc::clone(&self.approvals),
            audit: Arc::clone(&self.audit),
            server: self.server.clone(),
            out: Mutex::new(Box::new(client_out)),
            up: Mutex::new(Some(stdin)),
            st: Mutex::new(State::default()),
            jobs: Mutex::new(Some(job_tx)),
            workers: (Mutex::new(0), Condvar::new()),
            asks: AtomicUsize::new(0),
            max_asks: self.max_pending_asks,
            done: (Mutex::new(false), Condvar::new()),
        });

        let job_rx = Arc::new(Mutex::new(job_rx));
        for _ in 0..self.max_parallel_calls {
            *lock(&inner.workers.0) += 1;
            let (i, rx) = (Arc::clone(&inner), Arc::clone(&job_rx));
            if thread::Builder::new()
                .name("dos-call".into())
                .spawn(move || worker(&i, &rx))
                .is_err()
            {
                *lock(&inner.workers.0) -= 1;
            }
        }
        if *lock(&inner.workers.0) == 0 {
            eprintln!("decision-os: cannot start worker threads");
            return finish(&inner, child);
        }
        let i = Arc::clone(&inner);
        let up = thread::Builder::new()
            .name("dos-upstream".into())
            .spawn(move || pump_upstream(&i, stdout));
        let i = Arc::clone(&inner);
        let cl = thread::Builder::new()
            .name("dos-client".into())
            .spawn(move || pump_client(&i, client_in));
        if up.is_err() || cl.is_err() {
            eprintln!("decision-os: cannot start proxy threads");
            inner.set_done();
        }
        // The client reader may stay blocked in read() after the server exits;
        // it is detached, as in the oracle.
        inner.wait_done();
        finish(&inner, child)
    }
}

fn finish(inner: &Inner, mut child: Child) -> i32 {
    inner.close_jobs();
    inner.wait_workers();
    let _ = lock(&inner.out).flush();
    inner.close_upstream();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return s.code().unwrap_or(1),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => break,
        }
    }
    let _ = child.kill();
    child.wait().ok().and_then(|s| s.code()).unwrap_or(1)
}

#[derive(Default)]
struct State {
    pending: HashMap<String, Sender<Result<Value, String>>>,
    upstream_closed: bool,
    waiting: HashMap<String, CancelToken>,
    cancelled: HashSet<String>,
    list_ids: HashSet<String>,
    hints: HashMap<String, Vec<String>>,
}

struct Inner {
    engine: Arc<dyn DecisionEngine>,
    approvals: Arc<dyn Approvals>,
    audit: Arc<dyn AuditSink>,
    server: String,
    out: Mutex<Box<dyn Write + Send>>,
    up: Mutex<Option<ChildStdin>>,
    st: Mutex<State>,
    jobs: Mutex<Option<Sender<Value>>>,
    workers: (Mutex<usize>, Condvar),
    asks: AtomicUsize,
    max_asks: usize,
    done: (Mutex<bool>, Condvar),
}

struct WorkerGuard<'a>(&'a Inner);

impl Drop for WorkerGuard<'_> {
    fn drop(&mut self) {
        let (m, c) = &self.0.workers;
        let mut n = lock(m);
        *n = n.saturating_sub(1);
        c.notify_all();
    }
}

fn worker(inner: &Arc<Inner>, rx: &Mutex<Receiver<Value>>) {
    let _guard = WorkerGuard(inner);
    loop {
        let job = lock(rx).recv();
        match job {
            Ok(msg) => inner.gate_call(&msg),
            Err(_) => return,
        }
    }
}

fn pump_client<R: Read>(inner: &Inner, r: R) {
    let mut r = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut r)
            .take(MAX_CLIENT_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if line.len() > MAX_CLIENT_LINE_BYTES && line.last() != Some(&b'\n') {
                    inner.oversize_line();
                    break;
                }
                if !line.trim_ascii().is_empty() {
                    inner.on_client(&line);
                }
            }
        }
    }
    // Client closed its side: abort approval waits (nobody can answer in time),
    // let in-flight calls finish and still write their replies, since a
    // half-closed client may still be reading, then stop the server.
    inner.cancel_all_waits();
    inner.close_jobs();
    inner.wait_workers();
    inner.close_upstream();
    inner.set_done();
}

fn pump_upstream<R: Read>(inner: &Inner, r: R) {
    let mut r = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        match r.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if !line.trim_ascii().is_empty() {
                    inner.on_upstream(&line);
                }
            }
        }
    }
    let (pending, waits) = {
        let mut st = lock(&inner.st);
        st.upstream_closed = true;
        let p: Vec<_> = st.pending.drain().map(|(_, tx)| tx).collect();
        let w: Vec<_> = st.waiting.values().cloned().collect();
        (p, w)
    };
    for tx in pending {
        let _ = tx.send(Err("the MCP server exited".into()));
    }
    for w in waits {
        w.cancel();
    }
    inner.set_done();
}

/// What became of one server message.
enum Up {
    Forward(Value),
    Consumed,
}

/// What `govern` decided without blocking.
enum Step {
    Done(Option<Result<Value, Refusal>>),
    Ask(Box<AskCall>),
}

/// A call waiting for a human.
struct AskCall {
    params: Map<String, Value>,
    is_resource: bool,
    req: CallRequest,
    cap: String,
    reason: String,
    approval_id: String,
}

/// Frees one pending-Ask slot when the Ask thread ends.
struct AskSlot<'a>(&'a Inner);

impl Drop for AskSlot<'_> {
    fn drop(&mut self) {
        self.0.asks.fetch_sub(1, Ordering::SeqCst);
    }
}

enum Refusal {
    /// Tool result `isError` (or `-32001` for resources) with this reason.
    Blocked(String),
    /// JSON-RPC `-32603`.
    Internal(String),
}

impl Inner {
    // ---------------------------------------------------------------- io
    fn set_done(&self) {
        *lock(&self.done.0) = true;
        self.done.1.notify_all();
    }

    fn wait_done(&self) {
        let mut d = lock(&self.done.0);
        while !*d {
            d = self.done.1.wait(d).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close_jobs(&self) {
        lock(&self.jobs).take();
    }

    fn wait_workers(&self) {
        let mut n = lock(&self.workers.0);
        while *n > 0 {
            n = self.workers.1.wait(n).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close_upstream(&self) {
        lock(&self.up).take();
    }

    fn cancel_all_waits(&self) {
        let waits: Vec<_> = lock(&self.st).waiting.values().cloned().collect();
        for w in waits {
            w.cancel();
        }
    }

    fn to_client(&self, data: &[u8]) {
        let mut out = lock(&self.out);
        let body = data.trim_ascii_end();
        let ok = out
            .write_all(body)
            .and_then(|()| out.write_all(b"\n"))
            .and_then(|()| out.flush());
        if ok.is_err() {
            drop(out);
            self.set_done();
        }
    }

    fn send_json(&self, msg: &Value) {
        match serde_json::to_vec(msg) {
            Ok(b) => self.to_client(&b),
            Err(e) => eprintln!("decision-os: cannot encode a reply: {e}"),
        }
    }

    fn to_upstream(&self, data: &[u8]) -> Result<(), String> {
        let mut up = lock(&self.up);
        let Some(w) = up.as_mut() else {
            return Err("the MCP server input is closed".into());
        };
        w.write_all(data.trim_ascii_end())
            .and_then(|()| w.write_all(b"\n"))
            .and_then(|()| w.flush())
            .map_err(|e| format!("cannot write to the MCP server: {e}"))
    }

    // ---------------------------------------------------------------- client -> server
    fn on_client(&self, raw: &[u8]) {
        let msg = match strict::parse(raw) {
            Ok(v) => v,
            Err(e) => {
                // Deviation from the oracle (which forwards it): fail closed.
                eprintln!("decision-os: dropped a client message that is not strict JSON: {e}");
                return;
            }
        };
        match msg {
            Value::Array(items) => {
                let mut rest = Vec::new();
                let mut calls = Vec::new();
                if items.is_empty() {
                    self.drop_audited("an empty batch");
                }
                for m in items {
                    if !is_plain_message(&m) {
                        self.drop_audited("a batch element that is not a request, notification or response object");
                    } else if is_gated(&m) && has_id(&m) {
                        calls.push(m);
                    } else if self.admit_relay(&m) {
                        self.track(&m);
                        rest.push(m);
                    }
                }
                if !rest.is_empty() {
                    match serde_json::to_vec(&Value::Array(rest)) {
                        Ok(b) => {
                            let _ = self.to_upstream(&b);
                        }
                        Err(e) => eprintln!("decision-os: dropped a batch: {e}"),
                    }
                }
                for m in calls {
                    self.submit(m);
                }
            }
            Value::Object(_) => {
                if !is_plain_message(&msg) {
                    self.drop_audited(
                        "a client message that is not a request, notification or response object",
                    );
                } else if is_gated(&msg) && has_id(&msg) {
                    self.submit(msg);
                } else if self.admit_relay(&msg) {
                    self.track(&msg);
                    let _ = self.to_upstream(raw);
                }
            }
            _ => self.drop_audited("a client message that is not a JSON object or array"),
        }
    }

    /// Fail closed on a message that cannot be classified: log it, record a DENY, forward nothing.
    fn drop_audited(&self, what: &str) {
        eprintln!("decision-os: dropped {what}");
        self.audit_drop(what);
    }

    fn audit_drop(&self, what: &str) {
        let cap = format!("{}/(client message)", self.server);
        if let Err(e) = self.audit(&cap, "DENY", &format!("dropped {what}"), false) {
            eprintln!("decision-os: audit write failed for a dropped message: {e}");
        }
    }

    /// A client line over `MAX_CLIENT_LINE_BYTES`: audited; the caller stops reading.
    fn oversize_line(&self) {
        self.drop_audited(&format!(
            "a client line over {MAX_CLIENT_LINE_BYTES} bytes (closing the client side)"
        ));
    }

    /// Whether a plain client message that is not a gated call may be relayed: responses and
    /// the plumbing methods of the table. A gated method without an id would reach the server
    /// unchecked, and any other method is unknown; both are dropped and audited.
    fn admit_relay(&self, m: &Value) -> bool {
        let Some(name) = method(m) else { return true };
        match classify_method(Direction::ClientToServer, name) {
            MethodClass::Relay => true,
            MethodClass::Gate => {
                self.audit_drop("a gated call sent without an id");
                eprintln!("decision-os: dropped {name} sent without an id");
                false
            }
            MethodClass::ExplicitOnly | MethodClass::Drop => {
                self.drop_audited(&format!(
                    "a client message with a method not in the table ({name:?})"
                ));
                if let Some(id) = m.get("id") {
                    self.send_error(
                        id,
                        -32601,
                        "Decision OS: this method is not allowed through the gateway",
                    );
                }
                false
            }
        }
    }
    fn track(&self, m: &Value) {
        let Some(o) = m.as_object() else { return };
        match method(m) {
            Some("tools/list") => {
                if let Some(id) = o.get("id") {
                    lock(&self.st).list_ids.insert(key(id));
                }
            }
            Some("notifications/cancelled") => {
                let rid = o
                    .get("params")
                    .and_then(|p| p.get("requestId"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let k = key(&rid);
                let tok = {
                    let mut st = lock(&self.st);
                    st.cancelled.insert(k.clone());
                    st.waiting.get(&k).cloned()
                };
                if let Some(t) = tok {
                    t.cancel();
                }
            }
            _ => {}
        }
    }

    fn submit(&self, msg: Value) {
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let k = key(&id);
        lock(&self.st).waiting.insert(k.clone(), CancelToken::new());
        let sent = match lock(&self.jobs).as_ref() {
            Some(tx) => tx.send(msg).is_ok(),
            None => false,
        };
        if !sent {
            lock(&self.st).waiting.remove(&k);
            self.send_error(&id, -32603, "Decision OS: the gateway is shutting down");
        }
    }

    fn send_error(&self, id: &Value, code: i64, message: &str) {
        self.send_json(
            &json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
        );
    }

    // ---------------------------------------------------------------- one call
    fn gate_call(self: &Arc<Self>, msg: &Value) {
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        let k = key(&id);
        let cancel = lock(&self.st).waiting.get(&k).cloned().unwrap_or_default();
        match self.govern(msg, &id, &k) {
            Step::Done(res) => self.respond(msg, &id, &k, res),
            Step::Ask(ask) => self.defer_ask(msg, id, k, cancel, *ask),
        }
    }

    /// Hands an `Ask` to its own thread (bounded by `max_asks`) so the worker is free at once.
    fn defer_ask(
        self: &Arc<Self>,
        msg: &Value,
        id: Value,
        k: String,
        cancel: CancelToken,
        ask: AskCall,
    ) {
        let slots = self.asks.fetch_add(1, Ordering::SeqCst);
        if slots >= self.max_asks {
            self.asks.fetch_sub(1, Ordering::SeqCst);
            let r = self.refuse(
                &ask.cap,
                &format!(
                    "too many approvals are already pending ({}) ({})",
                    self.max_asks, ask.reason
                ),
            );
            self.respond(msg, &id, &k, Some(Err(r)));
            return;
        }
        *lock(&self.workers.0) += 1;
        let (me, m) = (Arc::clone(self), msg.clone());
        let (id2, k2) = (id.clone(), k.clone());
        let cap = ask.cap.clone();
        let spawned = thread::Builder::new()
            .name("dos-ask".into())
            .spawn(move || {
                let _worker = WorkerGuard(&me);
                let _slot = AskSlot(&me);
                let res = me.await_approval(&m, &k2, &cancel, ask);
                me.respond(&m, &id2, &k2, Some(res));
            });
        if spawned.is_err() {
            self.asks.fetch_sub(1, Ordering::SeqCst);
            *lock(&self.workers.0) -= 1;
            let r = self.refuse(&cap, "cannot start an approval thread");
            self.respond(msg, &id, &k, Some(Err(r)));
        }
    }

    /// Sends the reply for a decided call (`None`: a reply was already sent).
    fn respond(&self, msg: &Value, id: &Value, k: &str, res: Option<Result<Value, Refusal>>) {
        let id = id.clone();
        let k = k.to_owned();
        lock(&self.st).waiting.remove(&k);
        let Some(res) = res else { return };
        let is_resource = method(msg) != Some("tools/call");
        match res {
            Ok(mut out) => {
                if let Some(o) = out.as_object_mut() {
                    o.insert("id".into(), id);
                }
                self.send_json(&out);
            }
            Err(Refusal::Internal(e)) => {
                self.send_error(&id, -32603, &format!("Decision OS: {e}"));
            }
            Err(Refusal::Blocked(reason)) => {
                if lock(&self.st).cancelled.remove(&k) {
                    return; // the client cancelled; MCP says no response is sent
                }
                let name = if is_resource {
                    method(msg).unwrap_or_default().to_owned()
                } else {
                    msg.get("params")
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                let text = format!(
                    "Decision OS blocked `{}/{}`: {}. {}",
                    self.server, name, reason, BLOCK_HINT
                );
                if is_resource {
                    self.send_error(&id, -32001, &text);
                } else {
                    self.send_json(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"content": [{"type": "text", "text": text}], "isError": true},
                    }));
                }
            }
        }
    }

    /// Allow and Deny are decided here, never waiting on a human. `Done(None)`: a reply was
    /// already sent (bad request). An `Ask` is returned for [`Self::await_approval`].
    fn govern(&self, msg: &Value, id: &Value, k: &str) -> Step {
        let params: Map<String, Value> = msg
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let is_resource = method(msg) != Some("tools/call");
        let (name, arguments) = if method(msg) == Some("resources/read") {
            let mut a = Map::new();
            a.insert(
                "uri".into(),
                params.get("uri").cloned().unwrap_or(Value::Null),
            );
            (Some("resources/read".to_owned()), Value::Object(a))
        } else if is_resource {
            // Every other gated method: the method is the tool name, its params the arguments.
            (
                method(msg).map(str::to_owned),
                msg.get("params").cloned().unwrap_or(Value::Null),
            )
        } else {
            (
                params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                params.get("arguments").cloned().unwrap_or(Value::Null),
            )
        };
        let Some(name) = name.filter(|n| !n.is_empty()) else {
            self.send_error(id, -32602, "tools/call needs a tool name");
            return Step::Done(None);
        };
        let cap = format!("{}/{}", self.server, name);
        let arguments = match arguments {
            Value::Null => Map::new(),
            Value::Object(m) => m,
            _ => {
                return Step::Done(Some(Err(
                    self.refuse(&cap, "tool arguments must be a JSON object")
                )));
            }
        };
        let hints = lock(&self.st).hints.get(&name).cloned().unwrap_or_default();
        let req = CallRequest {
            server: self.server.clone(),
            tool: name,
            arguments,
            hints,
        };

        match self.engine.decide(&req, None) {
            Err(e) => Step::Done(Some(Err(
                self.internal(&cap, &format!("decision engine error: {e}"))
            ))),
            Ok(Verdict::Deny { reason }) => Step::Done(Some(Err(self.refuse(&cap, &reason)))),
            Ok(Verdict::Allow { reason }) => Step::Done(Some(self.release(
                msg,
                &params,
                is_resource,
                &req,
                &cap,
                &reason,
                k,
            ))),
            Ok(Verdict::Ask {
                reason,
                approval_id,
            }) => Step::Ask(Box::new(AskCall {
                params,
                is_resource,
                req,
                cap,
                reason,
                approval_id,
            })),
        }
    }

    /// The slow half of an `Ask`: wait for the human, then re-decide with the approval.
    fn await_approval(
        &self,
        msg: &Value,
        k: &str,
        cancel: &CancelToken,
        a: AskCall,
    ) -> Result<Value, Refusal> {
        let AskCall {
            params,
            is_resource,
            req,
            cap,
            reason,
            approval_id,
        } = a;
        let reason = match self.approvals.wait(&req, &approval_id, &reason, cancel) {
            ApprovalOutcome::Approved => {
                return match self.engine.decide(&req, Some(&approval_id)) {
                    Ok(Verdict::Allow { reason }) => {
                        self.release(msg, &params, is_resource, &req, &cap, &reason, k)
                    }
                    Ok(Verdict::Deny { reason }) => Err(self.refuse(&cap, &reason)),
                    Ok(Verdict::Ask { reason, .. }) => Err(self.refuse(
                        &cap,
                        &format!("the approval did not unlock this call ({reason})"),
                    )),
                    Err(e) => Err(self.internal(&cap, &format!("decision engine error: {e}"))),
                };
            }
            ApprovalOutcome::Unavailable => reason,
            ApprovalOutcome::Denied => format!("denied by you ({reason})"),
            ApprovalOutcome::Expired => {
                format!("no answer before the approval timeout ({reason})")
            }
            ApprovalOutcome::Cancelled => {
                if lock(&self.st).upstream_closed {
                    format!("the MCP server exited ({reason})")
                } else {
                    format!("the client cancelled the request ({reason})")
                }
            }
        };
        Err(self.refuse(&cap, &reason))
    }

    fn audit(
        &self,
        cap: &str,
        verdict: &'static str,
        reason: &str,
        executed: bool,
    ) -> Result<(), String> {
        // Enforcement OFF (observe mode) is stated on every entry, not only in the banner.
        let reason = match self.engine.enforcement_off() {
            Some(why) => format!("[ENFORCEMENT OFF: {why}] {reason}"),
            None => reason.to_owned(),
        };
        self.audit.record(&AuditEvent {
            tool: cap.to_owned(),
            verdict,
            reason,
            executed,
        })
    }

    fn refuse(&self, cap: &str, reason: &str) -> Refusal {
        if let Err(e) = self.audit(cap, "DENY", reason, false) {
            eprintln!("decision-os: audit write failed for a refusal: {e}");
        }
        Refusal::Blocked(reason.to_owned())
    }

    fn internal(&self, cap: &str, reason: &str) -> Refusal {
        if let Err(e) = self.audit(cap, "DENY", reason, false) {
            eprintln!("decision-os: audit write failed for a refusal: {e}");
        }
        Refusal::Internal(reason.to_owned())
    }

    /// The effect: forward the decided call and wait for the server's reply.
    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        msg: &Value,
        params: &Map<String, Value>,
        is_resource: bool,
        req: &CallRequest,
        cap: &str,
        reason: &str,
        k: &str,
    ) -> Result<Value, Refusal> {
        // Audit first: no record, no effect.
        if let Err(e) = self.audit(cap, "ALLOW", reason, true) {
            return Err(Refusal::Blocked(format!(
                "audit write failed (fail-closed): {e}"
            )));
        }
        let mut p = params.clone();
        match method(msg) {
            Some("resources/read") => {
                p.insert(
                    "uri".into(),
                    req.arguments.get("uri").cloned().unwrap_or(Value::Null),
                );
            }
            Some("tools/call") => {
                p.insert("arguments".into(), Value::Object(req.arguments.clone()));
            }
            _ => {}
        }
        let mut fwd = msg.clone();
        if is_resource && method(msg) != Some("resources/read") {
            // Forwarded exactly as decided: the original message.
        } else if let Some(o) = fwd.as_object_mut() {
            o.insert("params".into(), Value::Object(p));
        }
        let bytes = serde_json::to_vec(&fwd).map_err(|e| Refusal::Internal(e.to_string()))?;
        let (tx, rx) = channel();
        {
            let mut st = lock(&self.st);
            if st.upstream_closed {
                return Err(Refusal::Internal("the MCP server exited".into()));
            }
            st.pending.insert(k.to_owned(), tx);
        }
        if let Err(e) = self.to_upstream(&bytes) {
            lock(&self.st).pending.remove(k);
            return Err(Refusal::Internal(e));
        }
        match rx.recv() {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(Refusal::Internal(e)),
            Err(_) => Err(Refusal::Internal("the MCP server exited".into())),
        }
    }

    // ---------------------------------------------------------------- server -> client
    fn on_upstream(&self, raw: &[u8]) {
        // Strict like the client side: a line the client's parser might read differently from
        // ours must not reach the client (parser differential).
        let msg = match strict::parse(raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("decision-os: dropped a server message that is not strict JSON: {e}");
                self.audit_drop_server("a server line that is not strict JSON");
                return;
            }
        };
        match msg {
            Value::Array(items) => {
                if items.is_empty() {
                    self.audit_drop_server("an empty server batch");
                }
                let mut out = Vec::new();
                for m in items {
                    match self.upstream_one(m) {
                        Up::Forward(v) => out.push(v),
                        Up::Consumed => {}
                    }
                }
                if !out.is_empty() {
                    self.send_json(&Value::Array(out));
                }
            }
            Value::Object(_) => {
                // An unmodified single message keeps its exact bytes.
                let modified = method(&msg).is_none() && self.is_list_reply(&msg);
                match self.upstream_one(msg) {
                    Up::Forward(v) if modified => self.send_json(&v),
                    Up::Forward(_) => self.to_client(raw),
                    Up::Consumed => {}
                }
            }
            _ => self.audit_drop_server("a server message that is not a JSON object or array"),
        }
    }

    fn is_list_reply(&self, m: &Value) -> bool {
        m.get("id")
            .is_some_and(|id| lock(&self.st).list_ids.contains(&key(id)))
    }

    fn audit_drop_server(&self, what: &str) {
        let cap = format!("{}/(server message)", self.server);
        if let Err(e) = self.audit(&cap, "DENY", &format!("dropped {what}"), false) {
            eprintln!("decision-os: audit write failed for a dropped server message: {e}");
        }
    }

    /// One message from the server: relay, answer or drop it.
    fn upstream_one(&self, msg: Value) -> Up {
        if !is_plain_message(&msg) {
            eprintln!(
                "decision-os: dropped a server message that is not a request, notification or response"
            );
            self.audit_drop_server(
                "a server message that is not a request, notification or response",
            );
            return Up::Consumed;
        }
        if let Some(name) = method(&msg) {
            return self.upstream_request(msg.clone(), name);
        }
        let id = msg.get("id").map(key);
        let Some(k) = id else {
            return Up::Forward(msg);
        };
        let (tx, is_list) = {
            let mut st = lock(&self.st);
            (st.pending.remove(&k), st.list_ids.remove(&k))
        };
        if let Some(tx) = tx {
            let _ = tx.send(Ok(msg));
            return Up::Consumed;
        }
        if is_list {
            return Up::Forward(self.filter_tools(msg));
        }
        Up::Forward(msg)
    }

    /// A request or notification from the server, by the method table.
    fn upstream_request(&self, msg: Value, name: &str) -> Up {
        let cap = format!("{}/{}", self.server, name);
        let reply_err = |text: &str| {
            if let Some(id) = msg.get("id") {
                let e = json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32601, "message": format!("Decision OS: {text}")}});
                if let Ok(b) = serde_json::to_vec(&e) {
                    let _ = self.to_upstream(&b);
                }
            }
        };
        match classify_method(Direction::ServerToClient, name) {
            MethodClass::Relay => Up::Forward(msg),
            MethodClass::ExplicitOnly => {
                if !has_id(&msg) {
                    self.audit_drop_server(&format!(
                        "a server notification {name:?} that must be a request"
                    ));
                    return Up::Consumed;
                }
                if !self.engine.allows_server_request(&self.server, name) {
                    let why =
                        "server-initiated request denied: no policy rule explicitly allows it";
                    if let Err(e) = self.audit(&cap, "DENY", why, false) {
                        eprintln!("decision-os: audit write failed for a refusal: {e}");
                    }
                    reply_err(why);
                    return Up::Consumed;
                }
                // Audit first: no record, no effect.
                if let Err(e) = self.audit(
                    &cap,
                    "ALLOW",
                    "server-initiated request allowed by an explicit policy rule",
                    true,
                ) {
                    reply_err(&format!("audit write failed (fail-closed): {e}"));
                    return Up::Consumed;
                }
                Up::Forward(msg)
            }
            MethodClass::Gate | MethodClass::Drop => {
                eprintln!("decision-os: dropped a server message with method {name:?}");
                self.audit_drop_server(&format!(
                    "a server message with a method not in the table ({name:?})"
                ));
                reply_err("this method is not allowed from a server");
                Up::Consumed
            }
        }
    }
    fn filter_tools(&self, mut msg: Value) -> Value {
        let Some(tools) = msg
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(Value::as_array_mut)
        else {
            return msg;
        };
        let hide = self.engine.hide_denied_tools();
        tools.retain(|t| {
            let Some(name) = t.get("name").and_then(Value::as_str) else {
                return true;
            };
            let hints = tool_hints(t);
            lock(&self.st).hints.insert(name.to_owned(), hints.clone());
            if !hide {
                return true;
            }
            !matches!(
                self.engine.static_decision(&self.server, name, &hints),
                Ok(StaticVerdict::Deny) | Err(_)
            )
        });
        msg
    }
}
