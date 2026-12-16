//! Red team (review/rt-pep). `rt_fail_*` reproduce a finding and FAIL until fixed;
//! `rt_hold_*` pin an attack that was tried and held. See findings/pep-redteam.md.
//! No test touches the user's home: every path is under a fresh temp dir.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dos_exec::{
    ApprovalOutcome, Approvals, CallRequest, CancelToken, DecisionEngine, EngineError, Proxy,
    StaticVerdict, Verdict,
};
use dos_gateway::{FileApprovals, PolicyEngine};
use serde_json::{Value, json};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-rt-gw-{}-{name}", std::process::id()));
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

fn fake_server() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let name = format!("dos-exec-fake-mcp{}", std::env::consts::EXE_SUFFIX);
    let find = || {
        exe.ancestors()
            .skip(1)
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
    };
    if let Some(p) = find() {
        return p;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let st = Command::new(cargo)
        .args(["build", "-p", "dos-exec", "--bin", "dos-exec-fake-mcp"])
        .args(["--offline", "-j", "2"])
        .status()
        .unwrap();
    assert!(st.success());
    find().unwrap()
}

// ---------------------------------------------------------------- findings

/// RT-GW-01. "Always deny" is stored in learned.json. If that file becomes unreadable or
/// over 1 MiB, `load` returns no choices and a read-only tool the user denied is allowed
/// again (fail-open on corruption).
#[test]
fn rt_fail_corrupt_learned_file_must_not_lift_an_always_deny() {
    let dir = tmpdir("learned");
    let path = dir.join("learned.json");
    dos_ui::learned::record(&path, "s", "read_file", "deny").unwrap();
    let engine = PolicyEngine::from_policy_text("", "p", "claude-code").with_learned_file(&path);
    let denied =
        |e: &PolicyEngine| matches!(e.decide(&req("read_file"), None), Ok(Verdict::Deny { .. }));
    assert!(denied(&engine), "baseline: the learned deny applies");

    // 1) garbage (a BOM before the JSON is enough), 2) valid JSON padded over the size cap.
    let good = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("\u{feff}{good}")).unwrap();
    assert!(denied(&engine), "BOM-prefixed learned file lifted the deny");
    std::fs::write(&path, format!("{good}{}", " ".repeat(1_100_000))).unwrap();
    assert!(denied(&engine), "oversize learned file lifted the deny");
    let _ = std::fs::remove_dir_all(&dir);
}

/// RT-GW-02. Two identical Ask calls in flight share one approval record (the id is derived
/// from server, tool and arguments). One human approval releases both.
///
/// No fixed sleep (C9): each step waits for an event it can see. First the first wait's
/// record is on disk as `pending`. Then the second wait for the same id has either returned
/// or written its own record over the first one's (its reason shows: it shares the record).
/// Only then does the human approve, once.
#[test]
fn rt_fail_one_approval_releases_one_call() {
    fn until(what: &str, mut ok: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(30);
        while !ok() {
            assert!(Instant::now() < end, "{what} after 30 s");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let mut double = 0;
    let mut shared = 0;
    for round in 0..15 {
        let dir = tmpdir(&format!("appr{round}"));
        // long enough that no wait expires while the test is still setting up
        let fa = Arc::new(FileApprovals::new(&dir, Duration::from_secs(60)));
        let id = "ask-0123456789abcdef";
        let rec = dos_ui::approvals::record_path(&dir, id).unwrap();
        let approved = Arc::new(AtomicUsize::new(0));
        let spawn = |reason: &'static str| {
            let (fa, approved) = (fa.clone(), approved.clone());
            let done = Arc::new(AtomicBool::new(false));
            let d = done.clone();
            let h = std::thread::spawn(move || {
                let r = fa.wait(&req("write_file"), id, reason, &CancelToken::new());
                if r == ApprovalOutcome::Approved {
                    approved.fetch_add(1, Ordering::SeqCst);
                }
                d.store(true, Ordering::SeqCst);
            });
            (h, done)
        };
        let (ha, _) = spawn("ask-a");
        until("the first wait wrote no pending record", || {
            dos_ui::approvals::state(&rec).as_deref() == Some("pending")
        });
        let (hb, b_done) = spawn("ask-b");
        let b_shares = || {
            dos_ui::approvals::pending(&dir)
                .iter()
                .any(|p| p.id == id && p.reason == "ask-b")
        };
        until(
            "the second wait neither returned nor took the record",
            || b_done.load(Ordering::SeqCst) || b_shares(),
        );
        if b_shares() {
            shared += 1;
        }
        // the human approves once
        assert!(dos_ui::approvals::resolve(&dir, id, true).is_some());
        for h in [ha, hb] {
            h.join().unwrap();
        }
        if approved.load(Ordering::SeqCst) > 1 {
            double += 1;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert_eq!(
        shared, 0,
        "a second wait for the same id shared the first one's record in {shared}/15 rounds"
    );
    assert_eq!(
        double, 0,
        "one approval released two calls in {double}/15 rounds"
    );
}

struct Flood {
    asks: AtomicUsize,
}
impl DecisionEngine for Flood {
    fn decide(&self, r: &CallRequest, a: Option<&str>) -> Result<Verdict, EngineError> {
        if r.tool == "write_file" && a.is_none() {
            self.asks.fetch_add(1, Ordering::SeqCst);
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

/// RT-GW-03. Eight unanswered Ask calls occupy every worker; an allowed read call sent
/// after them waits for the approval timeout (up to 24 h by policy).
#[test]
fn rt_fail_ask_flood_must_not_starve_allowed_calls() {
    let dir = tmpdir("flood");
    let log = dir.join("up.log");
    let proxy = Proxy::new(
        Arc::new(Flood {
            asks: AtomicUsize::new(0),
        }),
        "fs",
    )
    .with_approvals(Arc::new(Hang));
    let argv = vec![
        fake_server().to_string_lossy().into_owned(),
        log.to_string_lossy().into_owned(),
    ];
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
    for i in 0..8 {
        let m = json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"write_file","arguments":{"n":i}}});
        writeln!(in_w, "{m}").unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    let m = json!({"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"read_file","arguments":{}}});
    writeln!(in_w, "{m}").unwrap();
    let end = Instant::now() + Duration::from_secs(4);
    let mut got = false;
    while Instant::now() < end && !got {
        std::thread::sleep(Duration::from_millis(50));
        got = seen.lock().unwrap().iter().any(|v| v["id"] == json!(100));
    }
    drop(in_w); // cancels the waits so the proxy ends
    let _ = h.join();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        got,
        "an allowed call got no reply while 8 Asks were pending"
    );
}

struct Endless {
    read: Arc<AtomicUsize>,
}
impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read.load(Ordering::SeqCst) > 160 * 1024 * 1024 {
            return Ok(0);
        }
        buf.fill(b'a');
        self.read.fetch_add(buf.len(), Ordering::SeqCst);
        Ok(buf.len())
    }
}

/// RT-GW-04. A client line with no newline is buffered without limit.
#[test]
fn rt_fail_oversize_client_line_is_bounded() {
    let read = Arc::new(AtomicUsize::new(0));
    let proxy = Proxy::new(
        Arc::new(Flood {
            asks: AtomicUsize::new(0),
        }),
        "fs",
    );
    let argv = vec![fake_server().to_string_lossy().into_owned()];
    let (_out_r, out_w) = std::io::pipe().unwrap();
    let r2 = read.clone();
    let h = std::thread::spawn(move || proxy.run(&argv, Endless { read: r2 }, out_w));
    let _ = h.join();
    let n = read.load(Ordering::SeqCst);
    assert!(n < 64 * 1024 * 1024, "proxy buffered {n} bytes of one line");
}

// ---------------------------------------------------------------- held

#[test]
fn rt_hold_planted_approved_record_is_replaced_not_honoured() {
    let dir = tmpdir("planted");
    let id = "ask-aaaaaaaaaaaaaaaa";
    std::fs::write(
        dir.join(format!("{id}.json")),
        json!({"id":id,"server":"s","tool":"write_file","reason":"x","state":"approved","created_unix":1}).to_string(),
    )
    .unwrap();
    let fa = FileApprovals::new(&dir, Duration::from_millis(400));
    let r = fa.wait(&req("write_file"), id, "ask", &CancelToken::new());
    assert_eq!(r, ApprovalOutcome::Expired);
    // an id that names another path is refused
    let r = fa.wait(&req("write_file"), "../x", "ask", &CancelToken::new());
    assert_eq!(r, ApprovalOutcome::Unavailable);
    let r = fa.wait(&req("write_file"), "NUL", "ask", &CancelToken::new());
    assert_eq!(r, ApprovalOutcome::Unavailable);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rt_hold_broken_policy_denies_even_with_learned_allow() {
    let dir = tmpdir("broken");
    let path = dir.join("learned.json");
    dos_ui::learned::record(&path, "s", "read_file", "allow").unwrap();
    for text in [
        "= nope",
        "ask_timeout_seconds = nan",
        "profile = \"open\"\nprofile = \"x\"",
    ] {
        let e = PolicyEngine::from_policy_text(text, "p", "c").with_learned_file(&path);
        assert!(
            matches!(e.decide(&req("read_file"), None), Ok(Verdict::Deny { .. })),
            "{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rt_fail_nested_batch_and_duplicate_keys_do_not_reach_upstream() {
    let dir = tmpdir("smuggle");
    let log = dir.join("up.log");
    let proxy = Proxy::new(
        Arc::new(Flood {
            asks: AtomicUsize::new(0),
        }),
        "fs",
    );
    let argv = vec![
        fake_server().to_string_lossy().into_owned(),
        log.to_string_lossy().into_owned(),
    ];
    let (in_r, mut in_w) = std::io::pipe().unwrap();
    let (out_r, out_w) = std::io::pipe().unwrap();
    let h = std::thread::spawn(move || proxy.run(&argv, in_r, out_w));
    std::thread::spawn(move || for _ in BufReader::new(out_r).lines() {});
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#;
    // nested batch, duplicate method key, id-less call
    writeln!(in_w, "[[{call}]]").unwrap();
    writeln!(in_w, r#"{{"jsonrpc":"2.0","id":2,"method":"ping","method":"tools/call","params":{{"name":"delete_everything"}}}}"#).unwrap();
    writeln!(
        in_w,
        r#"{{"jsonrpc":"2.0","method":"tools/call","params":{{"name":"delete_everything"}}}}"#
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(800));
    drop(in_w);
    let _ = h.join();
    let up = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!up.contains("delete_everything"), "reached upstream: {up}");
}

#[allow(dead_code)]
fn _unused(_: &Path) {}
