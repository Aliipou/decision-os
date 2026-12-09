//! Request checks and routes. Order: Host, Origin and fetch site, path shape, token, route.

use std::net::TcpStream;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use dos_audit::{VerifyOptions, verify_file_with_anchor_file_locked};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use serde_json::{Value, json};

use crate::approvals;
use crate::home::{Home, read_key};
use crate::http::{self, Limits, One, ReadError, Request};
use crate::learned;

pub(crate) const PAGE: &str = include_str!("dashboard.html");

pub(crate) struct Ctx {
    pub home: Home,
    pub token: String,
    pub port: u16,
    pub limits: Limits,
    pub resolving: std::sync::Mutex<()>,
}

pub(crate) struct Reply {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

fn reply_json(status: u16, v: &Value) -> Reply {
    Reply {
        status,
        content_type: "application/json",
        body: v.to_string().into_bytes(),
    }
}

fn refuse(status: u16, msg: &str) -> Reply {
    reply_json(status, &json!({ "error": msg }))
}

/// Compares in time that depends only on the lengths (the token length is public).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// The Host a browser sends for this server: anything else is DNS rebinding or a mistake.
pub(crate) fn host_ok(host: &str, port: u16) -> bool {
    let h = host.to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

pub(crate) fn origin_ok(origin: &str, port: u16) -> bool {
    let o = origin.to_ascii_lowercase();
    o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
}

/// Only plain absolute paths: no encoding, no dot segments, no empty segments, no backslash.
pub(crate) fn path_ok(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        && !path.contains("//")
        && !path.split('/').any(|seg| seg == "." || seg == "..")
}

/// Each value of query parameter `name`.
fn query_values<'a>(query: &'a str, name: &str) -> Vec<&'a str> {
    query
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k == name).then_some(v)
        })
        .collect()
}

/// The token from `X-DOS-Token`, or else from exactly one `t=` query parameter.
fn token_ok(ctx: &Ctx, req: &Request) -> bool {
    let given = match req.header("x-dos-token") {
        One::Once(v) => v,
        One::Repeated => return false,
        One::Absent => match query_values(&req.query, "t").as_slice() {
            [one] => one,
            _ => return false,
        },
    };
    ct_eq(given.as_bytes(), ctx.token.as_bytes())
}

/// Host, Origin and `Sec-Fetch-Site`: `Some(refusal)` if the request is not from this page
/// (or a local non-browser client).
fn origin_refusal(ctx: &Ctx, req: &Request) -> Option<Reply> {
    match req.header("host") {
        One::Once(h) if host_ok(h, ctx.port) => {}
        _ => return Some(refuse(403, "forbidden host")),
    }
    match req.header("origin") {
        One::Absent => {}
        One::Once(o) if origin_ok(o, ctx.port) => {}
        _ => return Some(refuse(403, "forbidden origin")),
    }
    match req.header("sec-fetch-site") {
        One::Absent => {}
        One::Once("same-origin" | "none") => {}
        _ => return Some(refuse(403, "forbidden origin")),
    }
    None
}

pub(crate) fn handle(ctx: &Ctx, req: &Request) -> Reply {
    if let Some(r) = origin_refusal(ctx, req) {
        return r;
    }
    if !path_ok(&req.path) {
        return refuse(400, "bad path");
    }
    if !token_ok(ctx, req) {
        if req.path == "/" {
            return Reply {
                status: 403,
                content_type: "text/plain; charset=utf-8",
                body: b"Open the dashboard with `decision-os ui`.".to_vec(),
            };
        }
        return refuse(403, "token");
    }
    route(ctx, req)
}

fn route(ctx: &Ctx, req: &Request) -> Reply {
    let segs: Vec<&str> = req.path.trim_start_matches('/').split('/').collect();
    let get = req.method == "GET";
    match segs.as_slice() {
        [""] if get => Reply {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: PAGE.as_bytes().to_vec(),
        },
        ["api", "approvals"] if get => list(&ctx.home),
        ["api", "approvals", id, verb @ ("approve" | "deny")] if !get => {
            resolve(ctx, req, id, *verb == "approve")
        }
        ["api", "audit", "status"] if get => reply_json(200, &audit_status(&ctx.home)),
        [""]
        | ["api", "approvals"]
        | ["api", "approvals", _, "approve" | "deny"]
        | ["api", "audit", "status"] => refuse(405, "method not allowed"),
        _ => refuse(404, "not found"),
    }
}

fn list(home: &Home) -> Reply {
    let pending: Vec<Value> = approvals::pending(&home.approvals())
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "server": p.server,
                "tool": p.tool,
                "reason": p.reason,
                "created_unix": p.created_unix,
            })
        })
        .collect();
    let learned: serde_json::Map<String, Value> = learned::load(&home.learned())
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    reply_json(200, &json!({ "pending": pending, "learned": learned }))
}

/// `always` from the query (`1|true|0|false`) or the JSON body (`{"always": bool}`); `Err`
/// for anything else.
fn always_flag(req: &Request) -> Result<bool, &'static str> {
    let from_query = match query_values(&req.query, "always").as_slice() {
        [] => false,
        ["1" | "true"] => true,
        ["0" | "false"] => false,
        _ => return Err("always must be 1, true, 0 or false"),
    };
    if req.body.is_empty() {
        return Ok(from_query);
    }
    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(&req.body) else {
        return Err("body must be a JSON object");
    };
    match m.get("always") {
        None => Ok(from_query),
        Some(Value::Bool(b)) => Ok(from_query || *b),
        Some(_) => Err("always must be a boolean"),
    }
}

fn resolve(ctx: &Ctx, req: &Request, id: &str, approve: bool) -> Reply {
    if !approvals::valid_id(id) {
        return refuse(400, "bad approval id");
    }
    let always = match always_flag(req) {
        Ok(a) => a,
        Err(e) => return refuse(400, e),
    };
    // One resolution at a time in this process: two clicks on the same approval get one
    // 200 and one 404, and two "always" writes never share the learned file's temp name.
    let _one = ctx
        .resolving
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let home = &ctx.home;
    if always && !learned::can_record(&home.learned()) {
        return refuse(
            500,
            "the learned-choices file is unreadable; nothing was changed",
        );
    }
    let Some((server, tool)) = approvals::resolve(&home.approvals(), id, approve) else {
        return refuse(404, "no pending approval");
    };
    let state = if approve { "approved" } else { "denied" };
    let choice = if approve { "allow" } else { "deny" };
    // The approval itself already counts; a failed "always" is reported, never retried
    // silently, and grants nothing beyond this one call.
    let remembered = always && learned::record(&home.learned(), &server, &tool, choice).is_ok();
    let failed = always && !remembered;
    let out = json!({
        "id": id,
        "state": state,
        "server": server,
        "tool": tool,
        "remembered": remembered,
        "error": failed.then_some("could not remember the choice"),
    });
    reply_json(if failed { 500 } else { 200 }, &out)
}

/// The one key of this home, as the verifier's key store.
struct HomeKey {
    kid: String,
    key: [u8; 32],
}

impl KeyStore for HomeKey {
    // Expiry is not represented, so the clock cannot be enforced here.
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid).then_some(self.key))
    }
}

fn status_fail(code: &str, line: Option<usize>) -> Value {
    json!({ "ok": false, "error": code, "line": line })
}

/// Runs the audit verifier on the home's log with its anchor. A missing log is fine only
/// when there is no anchor either (nothing was ever written).
pub(crate) fn audit_status(home: &Home) -> Value {
    let (log, anchor) = (home.audit(), home.audit_anchor());
    let anchored = anchor.exists();
    let len = match std::fs::metadata(&log) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !anchored => {
            return json!({ "ok": true, "entries": 0 });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return status_fail("log_missing", None);
        }
        Err(_) => return status_fail("io", None),
    };
    if len == 0 && !anchored {
        return json!({ "ok": true, "entries": 0 });
    }
    // The key file's contents never reach the reply.
    let Ok(secret) = read_key(&home.key()) else {
        return status_fail("key", None);
    };
    verify_with(&log, &anchor, &home.lock(), &secret)
}

/// Host clock in unix milliseconds. A clock before the epoch is negative, never substituted
/// with zero: this argument means "verify now".
fn unix_now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => match i64::try_from(e.duration().as_millis()) {
            Ok(ms) => ms.saturating_neg(),
            Err(_) => i64::MIN,
        },
    }
}

/// Reads under the gateway's lock (`Home::lock`), so a live append is never seen half written.
fn verify_with(log: &Path, anchor: &Path, lock: &Path, secret: &[u8; 32]) -> Value {
    let vk = SigningKey::from_bytes(secret).verifying_key();
    let keys = HomeKey {
        kid: vk.kid().to_hex(),
        key: vk.to_bytes(),
    };
    let opts = VerifyOptions {
        keys: &keys,
        now_unix_ms: unix_now_ms(),
        python_compat: false,
        anchor: None,
    };
    match verify_file_with_anchor_file_locked(log, anchor, lock, opts) {
        Ok(v) => json!({
            "ok": true,
            "entries": v.entries,
            "head_seq": v.head.as_ref().map(|h| h.seq),
            "head_hash": v.head.map(|h| h.entry_hash),
        }),
        Err(e) => status_fail(e.kind.code(), e.line),
    }
}

/// Serves one connection: read one request within the limits, answer, close.
pub(crate) fn serve_conn(ctx: &Ctx, mut s: TcpStream) {
    if !s.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
        return;
    }
    let _ = s.set_write_timeout(Some(ctx.limits.timeout));
    let _ = s.set_nodelay(true);
    let r = match http::read_request(&mut s, &ctx.limits) {
        Ok(req) => handle(ctx, &req),
        Err(ReadError::Status(code, msg)) => refuse(code, msg),
        Err(ReadError::Closed) => return,
    };
    http::respond(&mut s, r.status, r.content_type, &r.body);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_compares_whole_values() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn host_and_origin_need_loopback_and_this_port() {
        assert!(host_ok("127.0.0.1:8080", 8080));
        assert!(host_ok("LOCALHOST:8080", 8080));
        for h in [
            "127.0.0.1",
            "127.0.0.1:80",
            "[::1]:8080",
            "evil:8080",
            "127.0.0.1:8080 ",
        ] {
            assert!(!host_ok(h, 8080), "{h}");
        }
        assert!(origin_ok("http://localhost:8080", 8080));
        for o in [
            "null",
            "https://127.0.0.1:8080",
            "http://127.0.0.1:8081",
            "",
        ] {
            assert!(!origin_ok(o, 8080), "{o}");
        }
    }

    #[test]
    fn path_shapes() {
        for p in ["/", "/api/approvals", "/api/approvals/ask-1/approve"] {
            assert!(path_ok(p), "{p}");
        }
        for p in [
            "", "api", "/..", "/a/../b", "/./a", "//a", "/a%2f", "/a\\b", "/a b", "/é",
        ] {
            assert!(!path_ok(p), "{p}");
        }
        assert!(!path_ok(&format!("/{}", "a".repeat(300))));
    }

    #[test]
    fn query_values_split_on_ampersand() {
        assert_eq!(query_values("t=1&always=true&t=2", "t"), vec!["1", "2"]);
        assert_eq!(query_values("always", "always"), vec![""]);
        assert!(query_values("", "t").is_empty());
    }
}
