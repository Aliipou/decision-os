//! Perf baseline (ci/perf-baseline): end-to-end MCP `tools/call` latency through the real
//! `decision-os mcp-proxy` binary in front of the stub MCP server `dos-exec-fake-mcp`
//! (stdio, JSON lines), closed loop (one call in flight), legacy and trusted gate paths,
//! allowed and denied calls; plus the same stub without the gateway, cold start, peak RSS.
//! Linux only (reads /proc). Needs `target/release/dos-exec-fake-mcp` built beforehand:
//!   cargo build --release -p dos-exec --bin dos-exec-fake-mcp
//!   cargo test --release -p dos-cli --test perf_e2e -- --ignored --nocapture --test-threads=1
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../perf/stats.rs"]
mod stats;

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

/// Same policy as crates/dos-gateway/tests/trusted_wire.rs: `delete_everything` is denied,
/// `read_file` (read-only) is allowed by the default profile.
const POLICY: &str =
    "ask_timeout_seconds = 1\n\n[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\nreason = \"never\"\n";

fn fake_server() -> PathBuf {
    let dir = Path::new(BIN).parent().unwrap();
    let p = dir.join(format!("dos-exec-fake-mcp{}", std::env::consts::EXE_SUFFIX));
    assert!(p.is_file(), "{} missing: build it first (see module docs)", p.display());
    p
}

fn home(name: &str) -> PathBuf {
    let base = std::env::var("PERF_DISK_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let d = base.join(format!("dos-perf-e2e-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("policy.toml"), POLICY).unwrap();
    d
}

/// `None`: the stub alone (no gateway). `Some(path)`: gateway with `--path path`.
fn spawn(path: Option<&str>, home: &Path) -> Child {
    let mut c = match path {
        None => Command::new(fake_server()),
        Some(p) => {
            let mut c = Command::new(BIN);
            c.args(["mcp-proxy", "--home"])
                .arg(home)
                .args(["--client", "perf", "--server", "fake", "--path", p, "--"])
                .arg(fake_server());
            c
        }
    };
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    next: i64,
    started: Instant,
}

impl Session {
    fn start(path: Option<&str>, home: &Path) -> Session {
        let started = Instant::now();
        let mut child = spawn(path, home);
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Session { child, stdin, out, next: 1, started }
    }

    fn notify(&mut self, method: &str) {
        writeln!(self.stdin, "{}", json!({"jsonrpc": "2.0", "method": method})).unwrap();
        self.stdin.flush().unwrap();
    }

    /// Sends one request and blocks until the reply with the same id; returns it and the
    /// time from just before the write to just after the reply line was read.
    fn rpc(&mut self, method: &str, params: Value) -> (Value, Duration) {
        let id = self.next;
        self.next += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = format!("{msg}\n");
        let t = Instant::now();
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        let mut buf = String::new();
        loop {
            buf.clear();
            let n = self.out.read_line(&mut buf).unwrap();
            assert!(n > 0, "EOF from child while waiting for reply {id}");
            let Ok(v) = serde_json::from_str::<Value>(&buf) else { continue };
            if v.get("id") == Some(&json!(id)) {
                return (v, t.elapsed());
            }
        }
    }

    fn init(&mut self) -> Duration {
        let (v, d) = self.rpc(
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "perf", "version": "1"}}),
        );
        assert!(v.get("result").is_some(), "initialize failed: {v}");
        self.notify("notifications/initialized");
        d
    }

    fn proc_status(&self, key: &str) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).ok()?;
        s.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|x| x.parse().ok())
    }

    /// utime + stime of this process in clock ticks (USER_HZ, 100 on Linux x86-64).
    fn cpu_ticks(&self) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{}/stat", self.child.id())).ok()?;
        let rest = &s[s.rfind(')')? + 2..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
    }

    fn finish(mut self) -> Option<i32> {
        drop(self.stdin);
        self.child.wait().ok().and_then(|s| s.code())
    }
}

fn call_params(denied: bool) -> Value {
    if denied {
        json!({"name": "delete_everything", "arguments": {}})
    } else {
        json!({"name": "read_file", "arguments": {"path": "/tmp/x", "n": 1}})
    }
}

/// true if the reply is what the case expects (served for allowed, refused for denied).
fn reply_ok(v: &Value, denied: bool) -> bool {
    let refused = v.get("error").is_some() || v["result"]["isError"] == json!(true);
    let served = v["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|t| t.contains("/tmp/x"));
    if denied { refused && !served } else { served && !refused }
}

fn audit_lines(home: &Path) -> usize {
    std::fs::read_to_string(home.join("audit.jsonl"))
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

fn steady(label: &str, path: Option<&str>, denied: bool) -> usize {
    let (n, warmup) = stats::iters();
    let h = home(label);
    let mut s = Session::start(path, &h);
    s.init();
    let (tl, _) = s.rpc("tools/list", json!({}));
    assert!(tl.get("result").is_some(), "tools/list failed: {tl}");
    let params = call_params(denied);
    let mut bad = 0usize;
    let mut first_bad = String::new();
    for _ in 0..warmup {
        let (v, _) = s.rpc("tools/call", params.clone());
        if !reply_ok(&v, denied) {
            bad += 1;
            if first_bad.is_empty() {
                first_bad = v.to_string();
            }
        }
    }
    let cpu0 = s.cpu_ticks().unwrap_or(0);
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let (v, d) = s.rpc("tools/call", params.clone());
        samples.push(d.as_nanos() as f64);
        if !reply_ok(&v, denied) {
            bad += 1;
            if first_bad.is_empty() {
                first_bad = v.to_string();
            }
        }
    }
    let cpu1 = s.cpu_ticks().unwrap_or(0);
    let hwm = s.proc_status("VmHWM:").unwrap_or(0);
    let rss = s.proc_status("VmRSS:").unwrap_or(0);
    let code = s.finish();
    let lines = audit_lines(&h);
    let _ = std::fs::remove_dir_all(&h);
    let extra = format!(
        ",\"path\":\"{}\",\"case\":\"{}\",\"concurrency\":1,\"gateway_vmhwm_kb\":{hwm},\"gateway_vmrss_kb\":{rss},\"gateway_cpu_ticks_measured\":{},\"unexpected_replies\":{bad},\"audit_lines\":{lines},\"exit_code\":{}",
        path.unwrap_or("none"),
        if denied { "denied" } else { "allowed" },
        cpu1.saturating_sub(cpu0),
        code.map_or("null".to_owned(), |c| c.to_string()),
    );
    stats::report("e2e", label, &samples, 1, warmup, &extra);
    if bad > 0 {
        eprintln!("{label}: {bad} unexpected replies, first: {first_bad}");
    }
    bad
}

/// Cold start with a home that already holds the key: process spawn to `initialize` reply,
/// and spawn to the first `tools/call` reply.
fn cold(label: &str, path: Option<&str>) -> usize {
    let reps = stats::env_usize("PERF_COLD_N", 30);
    let h = home(label);
    // first run creates keys/audit; not measured
    let mut s = Session::start(path, &h);
    s.init();
    s.rpc("tools/call", call_params(false));
    s.finish();
    let mut to_init = Vec::new();
    let mut to_first = Vec::new();
    let mut hwm = Vec::new();
    let mut bad = 0usize;
    for _ in 0..reps {
        let mut s = Session::start(path, &h);
        s.init();
        to_init.push(s.started.elapsed().as_nanos() as f64);
        let (v, _) = s.rpc("tools/call", call_params(false));
        to_first.push(s.started.elapsed().as_nanos() as f64);
        if !reply_ok(&v, false) {
            bad += 1;
            eprintln!("{label}: cold first call failed: {v}");
        }
        hwm.push(s.proc_status("VmHWM:").unwrap_or(0));
        s.finish();
    }
    let _ = std::fs::remove_dir_all(&h);
    hwm.sort_unstable();
    let extra = format!(
        ",\"path\":\"{}\",\"vmhwm_kb_median\":{}",
        path.unwrap_or("none"),
        hwm.get(hwm.len() / 2).copied().unwrap_or(0)
    );
    stats::report("cold", &format!("{label}.spawn_to_initialize"), &to_init, 1, 0, &extra);
    stats::report("cold", &format!("{label}.spawn_to_first_call"), &to_first, 1, 0, &extra);
    bad
}

#[test]
#[ignore = "perf baseline; run explicitly"]
fn perf_e2e() {
    // Process start floor: `decision-os` with no arguments prints usage and exits 2.
    let reps = stats::env_usize("PERF_COLD_N", 30);
    let mut exec = Vec::new();
    for _ in 0..reps {
        let t = Instant::now();
        let o = Command::new(BIN).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
        exec.push(t.elapsed().as_nanos() as f64);
        assert_eq!(o.code(), Some(2));
    }
    stats::report("cold", "decision_os.exec_usage_exit", &exec, 1, 0, "");

    let bad = steady("stub_direct.allowed", None, false)
        + steady("legacy.allowed", Some("legacy"), false)
        + steady("legacy.denied", Some("legacy"), true)
        + steady("trusted.allowed", Some("trusted"), false)
        + steady("trusted.denied", Some("trusted"), true)
        + cold("stub_direct", None)
        + cold("legacy", Some("legacy"))
        + cold("trusted", Some("trusted"));
    assert_eq!(bad, 0, "some replies were not what the case expects (see stderr)");
}
