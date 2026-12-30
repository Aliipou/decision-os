//! The gateway is fully compromised: it sends dos-keyd whatever bytes it likes. keyd must
//! refuse every malformed, oversized, truncated or non-canonical frame without panicking or
//! dying, issue a permit only for a call its policy allows, spend a token once, run no
//! effect itself (D-05), and keep serving.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use dos_keyd_proto::permit::Permit;
use dos_keyd_proto::*;

const POLICY: &str = r#"
profile = "strict"

[[rule]]
tool = "read_file"
decision = "allow"

[[rule]]
tool = "write_file"
decision = "deny"

[[rule]]
tool = "delete_everything"
decision = "allow"
"#;

/// The owner's pinned manifest (the fake MCP server's tools).
const TOOLS: &str = r#"{"tools":[
 {"name":"read_file","annotations":{"readOnlyHint":true}},
 {"name":"write_file"},
 {"name":"delete_everything"},
 {"name":"ask_roots"},
 {"name":"wipe","annotations":{"destructiveHint":true}}]}"#;

struct Fx {
    root: PathBuf,
    child: Child,
    addr: String,
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start(name: &str) -> Fx {
    let root = std::env::temp_dir().join(format!("dos-keyd-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("policy.toml"), POLICY).unwrap();
    std::fs::write(root.join("tools.json"), TOOLS).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_dos-keyd"))
        .arg("serve")
        .args(["--home".as_ref(), root.join("home").as_os_str()])
        .args(["--policy".as_ref(), root.join("policy.toml").as_os_str()])
        .args(["--tools".as_ref(), root.join("tools.json").as_os_str()])
        .args(["--client", "t", "--server", "fake", "--tcp", "127.0.0.1:0"])
        .args(["--reversible", "read_file", "--reversible", "write_file"])
        .args(["--reversible", "ask_roots", "--reversible", "wipe"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    let addr = line
        .strip_prefix("dos-keyd: listening on ")
        .and_then(|r| r.split(' ').next())
        .unwrap_or_else(|| panic!("no ready line: {line}"))
        .to_owned();
    assert!(line.contains(" pub "), "{line}");
    std::thread::spawn(move || {
        let mut sink = String::new();
        let _ = err.read_to_string(&mut sink);
    });
    Fx { root, child, addr }
}

impl Fx {
    fn conn(&self) -> TcpStream {
        let s = TcpStream::connect(&self.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s
    }
    /// Sends raw bytes on a fresh connection, half-closes, returns everything keyd answered.
    fn raw(&self, bytes: &[u8]) -> Vec<u8> {
        let mut s = self.conn();
        let _ = s.write_all(bytes);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        out
    }
    fn ask(&self, r: &Request) -> Response {
        let out = self.raw(&encode_request(r).unwrap());
        decode_response(&out).unwrap_or_else(|e| panic!("{e:?}: {out:?}"))
    }
    fn alive(&mut self) {
        assert!(self.child.try_wait().unwrap().is_none(), "keyd died");
        assert!(matches!(self.ask(&Request::ListTools), Response::Ok(_)));
    }
}

fn call(tool: &str, args: &str) -> Request {
    Request::ToolCall {
        tool: tool.into(),
        args_jcs: args.as_bytes().to_vec(),
        consent: None,
    }
}

fn refused(r: &Response) -> (Status, &str) {
    match r {
        Response::Refused { status, code, .. } => (*status, code.as_str()),
        Response::Ok(b) => panic!("not refused: {}", String::from_utf8_lossy(b)),
    }
}

/// An OK body from keyd is a permit, and only ever for the one tool the policy allows.
fn assert_read_file_permit(body: &[u8]) -> Permit {
    let p =
        Permit::parse(body).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(body)));
    let d = String::from_utf8_lossy(&p.decision).into_owned();
    assert!(d.contains(r#""capability":"tool:fake/read_file""#), "{d}");
    assert!(d.contains(r#""verdict":"ALLOW""#), "{d}");
    p
}

#[test]
fn policy_decides_permits_and_spends_once() {
    let mut fx = start("policy");
    fx.alive();
    let permit = match fx.ask(&call("read_file", r#"{"path":"a.txt"}"#)) {
        Response::Ok(b) => assert_read_file_permit(&b),
        r => panic!("{r:?}"),
    };
    assert!(String::from_utf8_lossy(&permit.action).contains("a.txt"));
    assert_eq!(permit.hints, vec!["hint:readonly".to_owned()]);
    assert_eq!(
        refused(&fx.ask(&call("write_file", r#"{"path":"x"}"#))),
        (Status::Denied, "not_permitting")
    );
    assert_eq!(
        refused(&fx.ask(&call("no_such_tool", "{}"))),
        (Status::Denied, "unknown_tool")
    );
    // Strict profile: a tool with no rule and no read-only hint gets no permit.
    assert!(matches!(
        fx.ask(&call("ask_roots", "{}")),
        Response::Refused { .. }
    ));
    // destructiveHint is irreversible even when the owner listed the tool as reversible.
    assert_eq!(
        refused(&fx.ask(&call("wipe", "{}"))),
        (Status::Deferred, "cell_consent_required")
    );
    // Irreversible (not on the reversible list): refused without a dos-cell consent, and
    // with one (not verified yet).
    assert_eq!(
        refused(&fx.ask(&call("delete_everything", "{}"))),
        (Status::Deferred, "cell_consent_required")
    );
    let with = Request::ToolCall {
        tool: "delete_everything".into(),
        args_jcs: b"{}".to_vec(),
        consent: Some(CellConsent {
            thing: "db".into(),
            seq: 0,
            exp: u64::MAX,
            sigs: vec![[1; 64]],
        }),
    };
    assert_eq!(
        refused(&fx.ask(&with)),
        (Status::Deferred, "cell_consent_unverified")
    );
    // keyd runs no effects (D-05).
    let exec = Request::Execute {
        permit_jcs: permit.to_jcs().unwrap(),
    };
    assert_eq!(refused(&fx.ask(&exec)), (Status::Denied, "wrong_endpoint"));
    // SPEND: once, then already spent.
    let spend = Request::Spend {
        token: permit.token_bytes().unwrap(),
        expires_at_ms: 4_000_000_000_000,
    };
    let first = match fx.ask(&spend) {
        Response::Ok(b) => String::from_utf8(b).unwrap(),
        r => panic!("{r:?}"),
    };
    assert!(first.contains(r#""spend":"first""#), "{first}");
    let again = match fx.ask(&spend) {
        Response::Ok(b) => String::from_utf8(b).unwrap(),
        r => panic!("{r:?}"),
    };
    assert!(again.contains(r#""spend":"already_spent""#), "{again}");
    assert!(fx.root.join("home").join("audit.jsonl").is_file());
    assert!(fx.root.join("home").join("kernel.pub").is_file());
    fx.alive();
}

/// A tiny deterministic generator, so every run sends the same hostile corpus.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn header(kind: u8, len: u32) -> Vec<u8> {
    let mut h = Vec::from(REQUEST_MAGIC);
    h.push(VERSION);
    h.push(kind);
    h.extend_from_slice(&len.to_be_bytes());
    h
}

/// keyd's output is a sequence of well-formed response frames, each refusing (BAD_REQUEST,
/// DENIED, DEFERRED). A connection is a stream: "valid frame + one more byte" is a valid,
/// allowed call followed by a short header, and a bit flip inside the arguments can still be
/// a valid call to the allowed tool. For those (`may_run`), an OK answer is accepted, but it
/// must be a permit for the allowed tool.
fn assert_bad(out: &[u8], what: &str, may_run: bool) {
    let mut rest = out;
    while !rest.is_empty() {
        let mut cur = std::io::Cursor::new(rest);
        let frame = read_response_frame(&mut cur)
            .unwrap_or_else(|e| panic!("{what}: unreadable response {e:?} {out:?}"));
        rest = &rest[frame.len()..];
        match decode_response(&frame) {
            Ok(Response::Refused { status, .. }) => assert!(
                matches!(
                    status,
                    Status::BadRequest | Status::Denied | Status::Deferred
                ),
                "{what}: {status:?}"
            ),
            Ok(Response::Ok(body)) if may_run => {
                assert_read_file_permit(&body);
            }
            other => panic!("{what}: {other:?} {out:?}"),
        }
    }
}

#[test]
fn hostile_frames_are_refused_and_keyd_survives() {
    let mut fx = start("hostile");
    let valid = encode_request(&call("read_file", r#"{"path":"a"}"#)).unwrap();
    let mut corpus: Vec<(String, Vec<u8>)> = vec![
        ("empty header".into(), Vec::new()),
        ("oversize length".into(), header(KIND_TOOL_CALL, u32::MAX)),
        (
            "one past max".into(),
            header(KIND_TOOL_CALL, MAX_REQUEST_BODY as u32 + 1),
        ),
        ("bad magic".into(), b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        (
            "json".into(),
            br#"{"jsonrpc":"2.0","method":"tools/call"}"#.to_vec(),
        ),
        ("shell".into(), b"rm -rf / ; DROP TABLE users;".to_vec()),
        ("version 2".into(), {
            let mut v = valid.clone();
            v[4] = 2;
            v
        }),
        ("kind 0".into(), {
            let mut v = valid.clone();
            v[5] = 0;
            v
        }),
        ("list with body".into(), {
            let mut v = header(KIND_LIST_TOOLS, 1);
            v.push(0);
            v
        }),
        ("truncated".into(), valid[..valid.len() - 1].to_vec()),
        ("trailing".into(), {
            let mut v = valid.clone();
            v.push(0);
            v
        }),
    ];
    for args in [
        r#"{"path": "a"}"#,
        r#"{"b":1,"a":2}"#,
        r#"{"a":1.0}"#,
        "[]",
        r#"{"a":1,"a":1}"#,
    ] {
        let mut body = vec![9];
        body.extend_from_slice(b"read_file");
        body.extend_from_slice(&(args.len() as u32).to_be_bytes());
        body.extend_from_slice(args.as_bytes());
        body.push(0);
        let mut f = header(KIND_TOOL_CALL, body.len() as u32);
        f.extend_from_slice(&body);
        corpus.push((format!("non-canonical args {args}"), f));
    }
    for tool in ["read_file;rm", "../x", "", "read file", "réad"] {
        let args = b"{}";
        let mut body = vec![tool.len() as u8];
        body.extend_from_slice(tool.as_bytes());
        body.extend_from_slice(&(args.len() as u32).to_be_bytes());
        body.extend_from_slice(args);
        body.push(0);
        let mut f = header(KIND_TOOL_CALL, body.len() as u32);
        f.extend_from_slice(&body);
        corpus.push((format!("bad tool {tool:?}"), f));
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for i in 0..150 {
        let n = (rng.next() % 300) as usize;
        corpus.push((format!("random {i}"), rng.bytes(n)));
        let mut f = header((rng.next() % 4) as u8, n as u32);
        f.extend_from_slice(&rng.bytes(n));
        corpus.push((format!("random body {i}"), f));
        let mut g = valid.clone();
        let at = (rng.next() as usize) % g.len();
        g[at] ^= (rng.next() as u8) | 1;
        if at >= 10 {
            corpus.push((format!("bit flip {i} at {at}"), g));
        }
    }
    for (what, bytes) in &corpus {
        let out = fx.raw(bytes);
        let may_run = what.starts_with("bit flip") || what == "trailing";
        assert_bad(&out, what, may_run);
    }
    // A body that is announced but never sent, and a client that goes silent mid-header.
    {
        let mut s = fx.conn();
        s.write_all(&header(KIND_TOOL_CALL, 1000)).unwrap();
        drop(s);
        let mut s = fx.conn();
        s.write_all(b"DK").unwrap();
        drop(s);
    }
    fx.alive();
    // Two frames on one connection: both answered in order.
    let mut s = fx.conn();
    let mut two = encode_request(&Request::ListTools).unwrap();
    two.extend_from_slice(&encode_request(&call("write_file", "{}")).unwrap());
    s.write_all(&two).unwrap();
    let first = read_response_frame(&mut s).unwrap();
    assert!(matches!(decode_response(&first).unwrap(), Response::Ok(_)));
    let second = read_response_frame(&mut s).unwrap();
    assert_eq!(
        refused(&decode_response(&second).unwrap()),
        (Status::Denied, "not_permitting")
    );
}
