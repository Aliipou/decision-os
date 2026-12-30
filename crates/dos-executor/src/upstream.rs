//! The one upstream MCP server the executor launches and owns. Its stdin and stdout exist
//! only in this process, so the gateway cannot write to it: every effect goes through
//! `Pep::execute`. D-06: the server starts with an empty environment plus an explicit
//! allow-list of the executor's variables (where its credentials live), never the gateway's.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

/// Longest line read from the upstream.
const MAX_LINE: u64 = 8 * 1024 * 1024;

struct Io {
    stdin: ChildStdin,
    lines: Receiver<Value>,
    next_id: u64,
}

pub struct Upstream {
    io: Mutex<Io>,
    child: Mutex<Child>,
    timeout: Duration,
    /// `tools/list` as the server answered it at start.
    pub tools: Vec<Value>,
    /// Tool name to its hints (`hint:readonly`, `hint:destructive`, `hint:openworld`), from
    /// the server's own annotations, never from the gateway.
    pub hints: BTreeMap<String, Vec<String>>,
}

/// Oracle `tool_hints` (same as `dos_exec::tool_hints`, which the executor does not link).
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

impl Upstream {
    /// Starts `argv`, runs `initialize`, `notifications/initialized` and `tools/list`.
    pub fn start(
        argv: &[String],
        timeout: Duration,
        pass_env: &[String],
    ) -> Result<Upstream, String> {
        let (prog, args) = argv.split_first().ok_or("no upstream command")?;
        let mut cmd = Command::new(prog);
        cmd.env_clear();
        for name in pass_env {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        let mut child = cmd
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the upstream {prog}: {e}"))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err("the upstream has no pipes".into());
        };
        let (tx, rx) = channel();
        std::thread::Builder::new()
            .name("executor-upstream".into())
            .spawn(move || {
                let mut r = BufReader::new(stdout);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match (&mut r).take(MAX_LINE).read_until(b'\n', &mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(v) = serde_json::from_slice::<Value>(&line)
                                && tx.send(v).is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("cannot start the upstream reader: {e}"))?;
        let mut up = Upstream {
            io: Mutex::new(Io {
                stdin,
                lines: rx,
                next_id: 1,
            }),
            child: Mutex::new(child),
            timeout,
            tools: Vec::new(),
            hints: BTreeMap::new(),
        };
        up.request(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "dos-executor", "version": env!("CARGO_PKG_VERSION")}}),
        )?;
        up.notify("notifications/initialized")?;
        let listed = up.request("tools/list", json!({}))?;
        let tools = listed
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .ok_or("tools/list has no tools array")?;
        for t in &tools {
            if let Some(name) = t.get("name").and_then(Value::as_str) {
                up.hints.insert(name.to_owned(), tool_hints(t));
            }
        }
        up.tools = tools;
        Ok(up)
    }

    fn notify(&self, method: &str) -> Result<(), String> {
        let mut io = self.io.lock().map_err(|_| "upstream lock poisoned")?;
        let line = json!({"jsonrpc": "2.0", "method": method});
        writeln!(io.stdin, "{line}")
            .and_then(|()| io.stdin.flush())
            .map_err(|e| format!("upstream write failed: {e}"))
    }

    /// One request; waits for the response with the same id (other messages are dropped).
    /// `Ok` is the `result` member; an `error` member is `Err`.
    pub fn request(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut io = self.io.lock().map_err(|_| "upstream lock poisoned")?;
        let id = io.next_id;
        io.next_id = io.next_id.saturating_add(1);
        let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(io.stdin, "{line}")
            .and_then(|()| io.stdin.flush())
            .map_err(|e| format!("upstream write failed: {e}"))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match io.lines.recv_timeout(left) {
                Ok(msg) => {
                    if msg.get("id") != Some(&json!(id)) || msg.get("method").is_some() {
                        continue;
                    }
                    if let Some(r) = msg.get("result") {
                        return Ok(r.clone());
                    }
                    let e = msg.get("error").map_or_else(String::new, Value::to_string);
                    return Err(format!("upstream error: {e}"));
                }
                Err(RecvTimeoutError::Timeout) => return Err("upstream timed out".into()),
                Err(RecvTimeoutError::Disconnected) => return Err("upstream exited".into()),
            }
        }
    }

    /// `tools/call` with exactly `args` (the signed payload).
    pub fn call_tool(&self, tool: &str, args: &Map<String, Value>) -> Result<Value, String> {
        self.request("tools/call", json!({"name": tool, "arguments": args}))
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
