//! Fixes for the PR #17 red team (RT-TP1-01..04), with a real approval store: an approval
//! lifts an Ask only if this gateway's store holds it as human-approved for the same call,
//! client, server and tool, within its expiry; the id is spent once in the persistent spent
//! store; expired spent entries are purged (never unexpired ones); the model proxy gates
//! every route it relays and refuses the rest.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dos_core::store::{Spend, SpentStore, StoreError};
use dos_exec::{CallRequest, DecisionEngine, MediationRefusal, Verdict as Policy};
use dos_gateway::model::normalise_route;
use dos_gateway::trusted::{PURGE_MARGIN_MS, TrustedPath, kernel_dir};
use dos_gateway::{GatewaySettings, PolicyEngine, build_model_proxy, open_audit};
use dos_kernel::Target;
use dos_store::SqliteSpentStore;
use dos_ui::home::Home;
use serde_json::{Map, Value, json};

const POLICY: &str = "profile = \"open\"\n\n[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n";

fn root(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("dos-tp1fix-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    std::fs::create_dir_all(&r).unwrap();
    r
}

fn engine(client: &str) -> Arc<dyn DecisionEngine> {
    Arc::new(PolicyEngine::from_policy_text(POLICY, "p", client))
}

fn open(r: &Path) -> TrustedPath {
    let audit = r.join("audit.jsonl");
    let sink = open_audit(&audit, &[5u8; 32], Some(&r.join("audit.lock"))).unwrap();
    TrustedPath::open(&kernel_dir(&audit), sink, "t", engine("t"))
        .unwrap()
        .with_approvals(r.join("approvals"), Duration::from_secs(60))
}

fn args(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => panic!(),
    }
}

fn req(a: &Map<String, Value>) -> CallRequest {
    CallRequest {
        server: "fake".into(),
        tool: "write_file".into(),
        arguments: a.clone(),
        hints: vec![],
    }
}

/// The id the engine (client `client`) issues for this call.
fn issue(client: &str, a: &Map<String, Value>) -> String {
    match engine(client).decide(&req(a), None).unwrap() {
        Policy::Ask { approval_id, .. } => approval_id,
        v => panic!("{v:?}"),
    }
}

/// The gateway's store records the Ask, and a human approves it.
fn human_approves(r: &Path, id: &str) {
    let dir = r.join("approvals");
    dos_ui::approvals::write_pending(&dir, id, "fake", "write_file", "needs you").unwrap();
    assert!(dos_ui::approvals::resolve(&dir, id, true).is_some());
}

fn target() -> Target<'static> {
    Target::Tool {
        server: "fake",
        tool: "write_file",
    }
}

fn code(r: Result<impl std::fmt::Debug, MediationRefusal>) -> String {
    match r {
        Ok(v) => panic!("minted: {v:?}"),
        Err(
            MediationRefusal::Denied { code, .. }
            | MediationRefusal::Deferred { code, .. }
            | MediationRefusal::Indeterminate { code, .. },
        ) => code,
    }
}

#[test]
fn a_human_approved_id_releases_the_call_once_and_only_that_id() {
    let r = root("once");
    let tp = open(&r);
    let a = args(json!({"path": "/etc/x"}));
    let id = issue("t", &a);
    human_approves(&r, &id);
    // A forged nonce on the same call tag: no record, refused.
    let (head, _) = id.rsplit_once('-').unwrap();
    let forged = format!("{head}-0000000000000000");
    assert_eq!(
        code(tp.propose(target(), &a, &[], Some(&forged))),
        "verdict_defer"
    );
    // The approved id: minted once.
    assert!(tp.propose(target(), &a, &[], Some(&id)).is_ok());
    assert!(
        !r.join("approvals").join(format!("{id}.json")).exists(),
        "a used approval record is removed"
    );
    // Second use: refused (record gone, and the id is spent).
    assert!(tp.propose(target(), &a, &[], Some(&id)).is_err());
    // Even with the record planted back, the spent id refuses.
    human_approves(&r, &id);
    assert_eq!(
        code(tp.propose(target(), &a, &[], Some(&id))),
        "approval_spent"
    );
}

#[test]
fn an_approval_binds_the_canonical_call_and_the_client() {
    let r = root("bind");
    let tp = open(&r);
    // 1.0 and 1 are the same canonical call: the approval for one releases the signed form.
    let a = args(json!({"path": "/x", "n": 1.0}));
    let id = issue("t", &a);
    human_approves(&r, &id);
    assert!(tp.propose(target(), &a, &[], Some(&id)).is_ok());
    // An approval for other arguments does not release this call.
    let other = issue("t", &args(json!({"path": "/y"})));
    human_approves(&r, &other);
    assert_eq!(
        code(tp.propose(target(), &args(json!({"path": "/z"})), &[], Some(&other))),
        "verdict_defer"
    );
    // An id issued for another client, approved in the store, does not release it here.
    let a2 = args(json!({"path": "/w"}));
    let foreign = issue("someone-else", &a2);
    human_approves(&r, &foreign);
    assert_eq!(
        code(tp.propose(target(), &a2, &[], Some(&foreign))),
        "verdict_defer"
    );
}

fn plant(r: &Path, id: &str, state: &str, tool: &str, age_secs: u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let rec = json!({"id": id, "server": "fake", "tool": tool, "reason": "x",
        "state": state, "created_unix": now - age_secs});
    let dir = r.join("approvals");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{id}.json")), rec.to_string()).unwrap();
}

#[test]
fn pending_denied_expired_or_mismatched_records_release_nothing() {
    let r = root("records");
    let tp = open(&r);
    for (i, (state, tool, age)) in [
        ("pending", "write_file", 0),
        ("denied", "write_file", 0),
        ("approved", "write_file", 3600), // older than the 60 s ttl
        ("approved", "other_tool", 0),    // record names another tool
    ]
    .into_iter()
    .enumerate()
    {
        let a = args(json!({"case": i}));
        let id = issue("t", &a);
        plant(&r, &id, state, tool, age);
        assert_eq!(
            code(tp.propose(target(), &a, &[], Some(&id))),
            "verdict_defer",
            "{state} {tool} {age}"
        );
    }
}

struct Down;
impl SpentStore for Down {
    fn try_spend(&self, _id: &str, _exp: i64) -> Result<Spend, StoreError> {
        Err(StoreError::Unavailable)
    }
}

#[test]
fn an_approval_is_not_released_when_its_spend_cannot_be_recorded() {
    let r = root("down");
    let audit = r.join("audit.jsonl");
    let sink = open_audit(&audit, &[5u8; 32], None).unwrap();
    let tp = TrustedPath::open_with_spent_store(
        &kernel_dir(&audit),
        Box::new(Down),
        sink,
        "t",
        engine("t"),
    )
    .unwrap()
    .with_approvals(r.join("approvals"), Duration::from_secs(60));
    let a = args(json!({"p": 1}));
    let id = issue("t", &a);
    human_approves(&r, &id);
    let res = tp.propose(target(), &a, &[], Some(&id));
    assert!(
        matches!(res, Err(MediationRefusal::Indeterminate { .. })),
        "{res:?}"
    );
    assert_eq!(code(res), "spent_store_unavailable");
}

#[test]
fn opening_purges_long_expired_spent_entries_and_keeps_the_rest() {
    let r = root("purge");
    let kdir = kernel_dir(&r.join("audit.jsonl"));
    std::fs::create_dir_all(&kdir).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    {
        let db = SqliteSpentStore::open(kdir.join("spent.sqlite")).unwrap();
        assert_eq!(db.try_spend("old", now - 3_600_000).unwrap(), Spend::First);
        // Expired, but within the clock-skew margin: kept.
        assert_eq!(
            db.try_spend("recent", now - PURGE_MARGIN_MS / 2).unwrap(),
            Spend::First
        );
        assert_eq!(db.try_spend("live", now + 3_600_000).unwrap(), Spend::First);
    }
    drop(open(&r));
    let db = SqliteSpentStore::open(kdir.join("spent.sqlite")).unwrap();
    assert_eq!(
        db.try_spend("old", now + 1).unwrap(),
        Spend::First,
        "long-expired entry purged"
    );
    assert_eq!(
        db.try_spend("recent", now + 1).unwrap(),
        Spend::AlreadySpent
    );
    assert_eq!(db.try_spend("live", now + 1).unwrap(), Spend::AlreadySpent);
}

// ---- model proxy routes ----------------------------------------------------------------

#[test]
fn routes_are_normalised_before_matching() {
    for (raw, want) in [
        ("/v1/chat/completions", "/v1/chat/completions"),
        ("/V1/Chat/Completions", "/v1/chat/completions"),
        ("/v1//chat/completions/", "/v1/chat/completions"),
        ("/v1/chat/completions;x=1", "/v1/chat/completions"),
        ("/v1/chat%2Fcompletions", "/v1/chat/completions"),
        (
            "/v1/%63hat/completions?api-version=1#f",
            "/v1/chat/completions",
        ),
        ("/v1/messages;a=b/", "/v1/messages"),
    ] {
        assert_eq!(normalise_route(raw).unwrap().0, want, "{raw}");
    }
    assert_eq!(
        normalise_route("/x?api-version=2").unwrap().1.as_deref(),
        Some("api-version=2")
    );
    for bad in [
        "/v1/../chat/completions",
        "/v1/%2e%2e/x",
        "/v1/%zz",
        "/v1/%0a",
        "/v1/caf%C3%A9",
        "/a\\b",
    ] {
        assert!(normalise_route(bad).is_err(), "{bad}");
    }
}

/// An upstream that counts connections and replies `status` with `body` to each.
fn upstream(status: &'static str, body: String) -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = Arc::clone(&hits);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            h2.fetch_add(1, Ordering::SeqCst);
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = s.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.ends_with(b"}") {
                    break;
                }
            }
            let r = format!(
                "HTTP/1.0 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(r.as_bytes());
        }
    });
    (format!("http://{addr}"), hits)
}

fn completion_with_rm() -> String {
    json!({
        "id": "c", "object": "chat.completion", "model": "m",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
            "role": "assistant", "content": null,
            "tool_calls": [{"id": "b", "type": "function",
                "function": {"name": "rm", "arguments": "{\"path\": \"/\"}"}}]}}]
    })
    .to_string()
}

fn ask(proxy: std::net::SocketAddr, path: &str) -> String {
    let rb = r#"{"model":"m","messages":[]}"#;
    let mut c = TcpStream::connect(proxy).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        c,
        "POST {path} HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n{rb}",
        rb.len()
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn model_proxy(name: &str, up: &str) -> std::net::SocketAddr {
    let r = root(name);
    let h = Home(r.join("home"));
    std::fs::create_dir_all(&h.0).unwrap();
    std::fs::write(
        h.policy(),
        "profile = \"open\"\n\n[[rule]]\ntool = \"rm\"\ndecision = \"deny\"\n",
    )
    .unwrap();
    let mp = build_model_proxy(GatewaySettings::from_home(&h, "t", "llm").unwrap(), up).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || mp.serve(l));
    addr
}

#[test]
fn every_route_variant_and_every_success_status_is_gated() {
    for (i, status) in ["200 OK", "201 Created"].into_iter().enumerate() {
        let (up, _) = upstream(status, completion_with_rm());
        let proxy = model_proxy(&format!("variants{i}"), &up);
        for path in [
            "/v1/Chat/Completions",
            "/v1/chat/completions;x=1",
            "/v1//chat/completions/",
            "/v1/chat%2Fcompletions",
        ] {
            let text = ask(proxy, path);
            assert!(text.starts_with("HTTP/1.1 2"), "{status} {path}: {text}");
            assert!(
                !text.contains("\"name\":\"rm\""),
                "{status} {path}: delivered ungated: {text}"
            );
            assert!(text.contains("Blocked the `rm` tool call"), "{text}");
        }
    }
}

#[test]
fn unknown_or_malformed_routes_are_refused_and_never_reach_the_upstream() {
    let (up, hits) = upstream("200 OK", completion_with_rm());
    let proxy = model_proxy("unknown", &up);
    for (path, want) in [
        ("/v1beta/models/gemini-pro:generateContent", "HTTP/1.1 404"),
        ("/api/chat", "HTTP/1.1 404"),
        ("/v1/models", "HTTP/1.1 404"),
        ("/v1/../chat/completions", "HTTP/1.1 400"),
        ("/v1/chat/completions%zz", "HTTP/1.1 400"),
    ] {
        let text = ask(proxy, path);
        assert!(text.starts_with(want), "{path}: {text}");
        assert!(!text.contains("\"name\":\"rm\""), "{path}: {text}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a refused route reached the upstream"
    );
}
