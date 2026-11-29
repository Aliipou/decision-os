//! The dashboard server over real loopback sockets: token, Host, Origin, limits, timeouts,
//! traversal, and that approve/deny flip the record the proxy waits on.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dos_core::store::AuditSink as _;
use dos_ui::approvals::{state, write_pending};
use dos_ui::home::{Home, ensure_key};
use dos_ui::{Config, Server};

const TIMEOUT: Duration = Duration::from_millis(800);

struct T {
    port: u16,
    token: String,
    home: PathBuf,
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-ui-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn start(name: &str) -> T {
    let home = tmpdir(name);
    let mut cfg = Config::new(home.clone());
    cfg.request_timeout = TIMEOUT;
    let server = Server::bind(cfg).unwrap();
    assert!(server.local_addr().ip().is_loopback());
    let (port, token) = (server.port(), server.token().to_owned());
    assert_eq!(token.len(), 64);
    std::thread::spawn(move || server.run());
    T { port, token, home }
}

fn host(t: &T) -> String {
    format!("127.0.0.1:{}", t.port)
}

/// Sends raw bytes, half-closes, returns everything the server answered.
fn raw(port: u16, bytes: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(bytes);
    let _ = s.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn status(resp: &str) -> u16 {
    resp.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {resp:?}"))
}

fn body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

/// One request with the given headers (Host is added unless given) and body.
fn req(t: &T, method: &str, target: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut r = format!("{method} {target} HTTP/1.1\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        r.push_str(&format!("Host: {}\r\n", host(t)));
    }
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        r.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    r.push_str("\r\n");
    r.push_str(body);
    raw(t.port, r.as_bytes())
}

fn api(t: &T, method: &str, target: &str, body: &str) -> String {
    req(t, method, target, &[("X-DOS-Token", &t.token)], body)
}

fn json(resp: &str) -> serde_json::Value {
    serde_json::from_str(body(resp)).unwrap_or_else(|e| panic!("{e}: {resp}"))
}

fn plant(t: &T, id: &str) -> PathBuf {
    write_pending(&t.home.join("approvals"), id, "srv", "write_file", "asks").unwrap()
}

#[test]
fn the_page_needs_the_token_and_never_contains_it() {
    let t = start("page");
    for target in ["/", "/?t=", "/?t=00", &format!("/?t={}x", t.token)] {
        let r = req(&t, "GET", target, &[], "");
        assert_eq!(status(&r), 403, "{target}: {r}");
        assert!(!r.contains(&t.token));
    }
    let wrong = format!("/?t={}", "0".repeat(64));
    assert_eq!(status(&req(&t, "GET", &wrong, &[], "")), 403);
    let r = req(&t, "GET", &format!("/?t={}", t.token), &[], "");
    assert_eq!(status(&r), 200, "{r}");
    assert!(body(&r).contains("Decision OS"));
    assert!(
        !body(&r).contains(&t.token),
        "token templated into the page"
    );
    let head = r.split("\r\n\r\n").next().unwrap().to_ascii_lowercase();
    for h in [
        "content-security-policy: default-src 'none'",
        "x-frame-options: deny",
        "referrer-policy: no-referrer",
        "cache-control: no-store",
        "x-content-type-options: nosniff",
        "content-type: text/html",
    ] {
        assert!(head.contains(h), "missing {h}: {head}");
    }
}

#[test]
fn every_api_call_needs_the_token_by_header_or_query() {
    let t = start("token");
    let bad = [
        String::new(),
        "0".repeat(64),
        t.token[..63].to_owned(),
        format!("{}0", t.token),
        t.token.to_ascii_uppercase(),
    ];
    for target in ["/api/approvals", "/api/audit/status"] {
        assert_eq!(status(&req(&t, "GET", target, &[], "")), 403, "{target}");
        for b in &bad {
            let r = req(&t, "GET", target, &[("X-DOS-Token", b)], "");
            assert_eq!(status(&r), 403, "{target} {b}");
            let r = req(&t, "GET", &format!("{target}?t={b}"), &[], "");
            assert_eq!(status(&r), 403, "{target}?t={b}");
        }
        assert_eq!(status(&api(&t, "GET", target, "")), 200, "{target}");
        let q = format!("{target}?t={}", t.token);
        assert_eq!(status(&req(&t, "GET", &q, &[], "")), 200, "{q}");
        // a good query token does not rescue a bad header token
        let r = req(&t, "GET", &q, &[("X-DOS-Token", "nope")], "");
        assert_eq!(status(&r), 403);
        // a repeated token is ambiguous
        let r = req(&t, "GET", &format!("{q}&t={}", t.token), &[], "");
        assert_eq!(status(&r), 403);
    }
    // POST without the token changes nothing
    let p = plant(&t, "ask-tok");
    let r = req(&t, "POST", "/api/approvals/ask-tok/approve", &[], "");
    assert_eq!(status(&r), 403);
    assert_eq!(state(&p).as_deref(), Some("pending"));
}

#[test]
fn a_foreign_host_header_is_refused() {
    let t = start("host");
    let tok = t.token.clone();
    let other = format!("127.0.0.1:{}", t.port.wrapping_add(1));
    let rebound = format!("evil.example:{}", t.port);
    let ip_spoof = format!("127.0.0.1.evil.example:{}", t.port);
    for h in [
        rebound.as_str(),
        other.as_str(),
        "127.0.0.1",
        "localhost",
        ip_spoof.as_str(),
        "",
    ] {
        let r = req(
            &t,
            "GET",
            "/api/approvals",
            &[("Host", h), ("X-DOS-Token", &tok)],
            "",
        );
        assert_eq!(status(&r), 403, "Host {h:?}: {r}");
    }
    // missing Host
    let r = raw(
        t.port,
        format!("GET /api/approvals HTTP/1.1\r\nX-DOS-Token: {tok}\r\n\r\n").as_bytes(),
    );
    assert_eq!(status(&r), 403, "{r}");
    // two Host headers, one good
    let r = raw(
        t.port,
        format!(
            "GET /api/approvals HTTP/1.1\r\nHost: {}\r\nHost: evil.example\r\nX-DOS-Token: {tok}\r\n\r\n",
            host(&t)
        )
        .as_bytes(),
    );
    assert_eq!(status(&r), 403, "{r}");
    for h in [
        format!("localhost:{}", t.port),
        format!("LocalHost:{}", t.port),
    ] {
        let r = req(
            &t,
            "GET",
            "/api/approvals",
            &[("Host", &h), ("X-DOS-Token", &tok)],
            "",
        );
        assert_eq!(status(&r), 200, "Host {h}: {r}");
    }
}

#[test]
fn a_foreign_origin_is_refused_and_changes_nothing() {
    let t = start("origin");
    let tok = t.token.clone();
    let p = plant(&t, "ask-o");
    let wrong_port = format!("http://127.0.0.1:{}", t.port.wrapping_add(1));
    for o in ["http://evil.example", "null", wrong_port.as_str(), ""] {
        let r = req(
            &t,
            "POST",
            "/api/approvals/ask-o/approve",
            &[("X-DOS-Token", &tok), ("Origin", o)],
            "",
        );
        assert_eq!(status(&r), 403, "Origin {o:?}: {r}");
        assert_eq!(state(&p).as_deref(), Some("pending"));
    }
    let r = req(
        &t,
        "POST",
        "/api/approvals/ask-o/approve",
        &[("X-DOS-Token", &tok), ("Sec-Fetch-Site", "cross-site")],
        "",
    );
    assert_eq!(status(&r), 403, "{r}");
    assert_eq!(state(&p).as_deref(), Some("pending"));
    let good = format!("http://127.0.0.1:{}", t.port);
    let r = req(
        &t,
        "POST",
        "/api/approvals/ask-o/approve",
        &[
            ("X-DOS-Token", &tok),
            ("Origin", &good),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        "",
    );
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(state(&p).as_deref(), Some("approved"));
}

#[test]
fn oversize_requests_are_refused() {
    let t = start("size");
    let tok = t.token.clone();
    // a head over 8 KiB
    let big = "a".repeat(20_000);
    let r = req(
        &t,
        "GET",
        "/api/approvals",
        &[("X-DOS-Token", &tok), ("X-Pad", &big)],
        "",
    );
    assert_eq!(status(&r), 431, "{}", &r[..r.len().min(200)]);
    // too many headers
    let many: Vec<(String, String)> = (0..100).map(|i| (format!("X-H{i}"), "v".into())).collect();
    let mut h: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    h.push(("X-DOS-Token", &tok));
    assert_eq!(status(&req(&t, "GET", "/api/approvals", &h, "")), 431);
    // a declared body over the limit is refused before it is read
    let p = plant(&t, "ask-big");
    let r = raw(
        t.port,
        format!(
            "POST /api/approvals/ask-big/approve HTTP/1.1\r\nHost: {}\r\nX-DOS-Token: {tok}\r\nContent-Length: 1000000\r\n\r\n",
            host(&t)
        )
        .as_bytes(),
    );
    assert_eq!(status(&r), 413, "{r}");
    // chunked bodies are not accepted at all
    let r = raw(
        t.port,
        format!(
            "POST /api/approvals/ask-big/approve HTTP/1.1\r\nHost: {}\r\nX-DOS-Token: {tok}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            host(&t)
        )
        .as_bytes(),
    );
    assert_eq!(status(&r), 501, "{r}");
    // a bad or repeated Content-Length
    for cl in [
        "Content-Length: x\r\n",
        "Content-Length: 0\r\nContent-Length: 0\r\n",
        "Content-Length: -1\r\n",
    ] {
        let r = raw(
            t.port,
            format!(
                "POST /api/approvals/ask-big/approve HTTP/1.1\r\nHost: {}\r\nX-DOS-Token: {tok}\r\n{cl}\r\n",
                host(&t)
            )
            .as_bytes(),
        );
        assert_eq!(status(&r), 400, "{cl}: {r}");
    }
    assert_eq!(state(&p).as_deref(), Some("pending"));
}

#[test]
fn a_slow_request_is_cut_off_at_the_deadline() {
    let t = start("slow");
    // stops sending in the middle of the head
    let mut s = TcpStream::connect(("127.0.0.1", t.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("GET /api/approvals HTTP/1.1\r\nHost: {}\r\n", host(&t)).as_bytes())
        .unwrap();
    let start = Instant::now();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "took {took:?}");
    assert_eq!(status(&String::from_utf8_lossy(&out)), 408);

    // dribbles one byte at a time: progress does not extend the deadline
    let mut s = TcpStream::connect(("127.0.0.1", t.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let start = Instant::now();
    let mut out = Vec::new();
    let line = b"GET /api/approvals HTTP/1.1\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for b in line {
        if s.write_all(&[*b]).is_err() {
            break;
        }
        let mut buf = [0u8; 512];
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                break;
            }
            Err(_) => {}
        }
        if start.elapsed() > Duration::from_secs(5) {
            break;
        }
    }
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
    out.extend_from_slice(&rest);
    let took = start.elapsed();
    assert!(
        took < Duration::from_secs(4),
        "dribbling kept it open {took:?}"
    );
    assert_eq!(status(&String::from_utf8_lossy(&out)), 408);
}

#[test]
fn approve_and_deny_flip_the_record_the_proxy_waits_on() {
    let t = start("flip");
    let a = plant(&t, "ask-a");
    let d = plant(&t, "ask-d");
    let listed = json(&api(&t, "GET", "/api/approvals", ""));
    let ids: Vec<&str> = listed["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), 2, "{listed}");
    assert!(ids.contains(&"ask-a") && ids.contains(&"ask-d"));
    assert_eq!(listed["pending"][0]["server"], "srv");
    assert_eq!(listed["pending"][0]["tool"], "write_file");

    let r = api(&t, "POST", "/api/approvals/ask-a/approve", "");
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(json(&r)["state"], "approved");
    assert_eq!(state(&a).as_deref(), Some("approved"));
    let r = api(&t, "POST", "/api/approvals/ask-d/deny", "{}");
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(state(&d).as_deref(), Some("denied"));
    // single resolution: a resolved record cannot be flipped again
    assert_eq!(
        status(&api(&t, "POST", "/api/approvals/ask-d/approve", "")),
        404
    );
    assert_eq!(state(&d).as_deref(), Some("denied"));
    assert_eq!(
        status(&api(&t, "POST", "/api/approvals/ask-none/approve", "")),
        404
    );
    // nothing remembered without `always`
    assert!(dos_ui::learned::load(&Home(t.home.clone()).learned()).is_empty());
    assert_eq!(
        json(&api(&t, "GET", "/api/approvals", ""))["pending"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn always_records_the_learned_choice() {
    let t = start("always");
    let learned = Home(t.home.clone()).learned();
    plant(&t, "ask-1");
    let r = api(
        &t,
        "POST",
        "/api/approvals/ask-1/deny",
        r#"{"always":true}"#,
    );
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(json(&r)["remembered"], true);
    assert_eq!(
        dos_ui::learned::load(&learned),
        vec![(
            dos_decision::learned_key("*", "srv", "write_file"),
            "deny".to_owned()
        )]
    );
    let _ = std::fs::write(t.home.join("approvals").join("x.json"), "");
    write_pending(&t.home.join("approvals"), "ask-2", "srv", "write_file", "r").unwrap();
    let r = api(&t, "POST", "/api/approvals/ask-2/approve?always=1", "");
    assert_eq!(status(&r), 200, "{r}");
    assert_eq!(
        dos_ui::learned::load(&learned),
        vec![(
            dos_decision::learned_key("*", "srv", "write_file"),
            "allow".to_owned()
        )]
    );
    let listed = json(&api(&t, "GET", "/api/approvals", ""));
    assert_eq!(listed["learned"]["*|srv|write_file"], "allow", "{listed}");
}

#[test]
fn malformed_bodies_and_methods_are_refused() {
    let t = start("bodies");
    let p = plant(&t, "ask-b");
    for b in ["not json", "[1]", r#"{"always":"yes"}"#, r#"{"always":1}"#] {
        let r = api(&t, "POST", "/api/approvals/ask-b/approve", b);
        assert_eq!(status(&r), 400, "{b}: {r}");
        assert_eq!(state(&p).as_deref(), Some("pending"));
    }
    let r = api(&t, "POST", "/api/approvals/ask-b/approve?always=maybe", "");
    assert_eq!(status(&r), 400, "{r}");
    assert_eq!(
        status(&api(&t, "GET", "/api/approvals/ask-b/approve", "")),
        405
    );
    assert_eq!(status(&api(&t, "POST", "/api/approvals", "")), 405);
    assert_eq!(status(&api(&t, "PUT", "/api/approvals", "")), 405);
    assert_eq!(
        status(&api(&t, "POST", "/api/approvals/ask-b/maybe", "")),
        404
    );
    let r = raw(t.port, b"GET / HTTP/2.0\r\n\r\n");
    assert_eq!(status(&r), 505, "{r}");
    let r = raw(t.port, b"garbage\r\n\r\n");
    assert_eq!(status(&r), 400, "{r}");
    let r = raw(
        t.port,
        format!("GET http://evil/ HTTP/1.1\r\nHost: {}\r\n\r\n", host(&t)).as_bytes(),
    );
    assert_eq!(status(&r), 400, "{r}");
    assert_eq!(state(&p).as_deref(), Some("pending"));
}

#[test]
fn traversal_ids_and_paths_are_refused() {
    let t = start("traversal");
    // a pending-looking record outside the approvals directory
    let outside = t.home.join("secret.json");
    std::fs::write(
        &outside,
        r#"{"id":"secret","server":"s","tool":"t","state":"pending","created_unix":1}"#,
    )
    .unwrap();
    std::fs::create_dir_all(t.home.join("approvals")).unwrap();
    let long = "a".repeat(65);
    for id in [
        "..",
        "..%2fsecret",
        "%2e%2e%2fsecret",
        "..\\secret",
        "a\\..\\..\\secret",
        "..%5csecret",
        "",
        long.as_str(),
        "secret.json",
        "ask-1%00",
        "ask%20one",
    ] {
        let target = format!("/api/approvals/{id}/approve");
        let r = api(&t, "POST", &target, "");
        let code = status(&r);
        assert!(code == 400 || code == 404, "{target}: {r}");
    }
    let r = api(&t, "POST", "/api/approvals/../../secret/approve", "");
    assert!(matches!(status(&r), 400 | 404), "{r}");
    let after = std::fs::read_to_string(&outside).unwrap();
    assert!(after.contains(r#""state":"pending""#), "{after}");
    // nothing on disk is served and there is no listing
    for target in [
        "/api",
        "/api/",
        "/approvals",
        "/api/approvals/",
        "/../secret.json",
        "/secret.json",
        "/%2e%2e/secret.json",
        "//api/approvals",
        "/api//approvals",
        "/api/audit",
    ] {
        let r = api(&t, "GET", target, "");
        let code = status(&r);
        assert!(code == 400 || code == 404, "{target}: {r}");
        assert!(!r.contains("secret"), "{target}: {r}");
    }
}

fn audit_status(t: &T) -> serde_json::Value {
    let r = api(t, "GET", "/api/audit/status", "");
    assert_eq!(status(&r), 200, "{r}");
    json(&r)
}

fn write_log(home: &Path, n: usize) {
    let h = Home(home.to_path_buf());
    let secret = ensure_key(&h).unwrap();
    let sink = dos_audit::FileSink::open(h.audit(), &secret).unwrap();
    for i in 0..n {
        sink.append(format!(r#"{{"actor":"a","tool":"t{i}","verdict":"ALLOW"}}"#).as_bytes())
            .unwrap();
    }
}

#[test]
fn audit_status_runs_the_verifier_on_the_home_log() {
    let t = start("audit");
    let s = audit_status(&t);
    assert_eq!(s["ok"], true, "{s}");
    assert_eq!(s["entries"], 0);

    write_log(&t.home, 3);
    let s = audit_status(&t);
    assert_eq!(s["ok"], true, "{s}");
    assert_eq!(s["entries"], 3);

    // a tampered entry
    let h = Home(t.home.clone());
    let log = std::fs::read_to_string(h.audit()).unwrap();
    std::fs::write(h.audit(), log.replacen("\"t1\"", "\"tX\"", 1)).unwrap();
    let s = audit_status(&t);
    assert_eq!(s["ok"], false, "{s}");
    assert!(s["error"].is_string());

    // a truncated log (last entry dropped): the anchor catches it
    let lines: Vec<&str> = log.lines().collect();
    std::fs::write(h.audit(), format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    let s = audit_status(&t);
    assert_eq!(s["ok"], false, "{s}");
    assert_eq!(s["error"], "truncated");

    // the log deleted while its anchor remains
    std::fs::remove_file(h.audit()).unwrap();
    let s = audit_status(&t);
    assert_eq!(s["ok"], false, "{s}");

    // the anchor deleted while the log has entries
    std::fs::write(h.audit(), &log).unwrap();
    std::fs::remove_file(h.audit_anchor()).unwrap();
    let s = audit_status(&t);
    assert_eq!(s["ok"], false, "{s}");
    assert_eq!(s["error"], "anchor_missing");

    // an unreadable key with a log present
    std::fs::write(h.key(), "not hex").unwrap();
    let s = audit_status(&t);
    assert_eq!(s["ok"], false, "{s}");
    assert_eq!(s["error"], "key");
    assert!(!s.to_string().contains("not hex"));
}

#[test]
fn tokens_differ_per_run() {
    let a = Server::bind(Config::new(tmpdir("tok-a"))).unwrap();
    let b = Server::bind(Config::new(tmpdir("tok-b"))).unwrap();
    assert_ne!(a.token(), b.token());
    assert!(a.token().chars().all(|c| c.is_ascii_hexdigit()));
    assert!(
        a.url()
            .starts_with(&format!("http://127.0.0.1:{}/?t=", a.port()))
    );
    assert!(a.url().ends_with(a.token()));
}

// ---- Attacks tried after the first green run; each stays as a permanent test. ----

#[test]
fn concurrent_resolutions_of_one_approval_give_exactly_one_success() {
    let t = std::sync::Arc::new(start("race"));
    for round in 0..5 {
        let id = format!("ask-race{round}");
        let p = plant(&t, &id);
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let t = std::sync::Arc::clone(&t);
                let id = id.clone();
                std::thread::spawn(move || {
                    let verb = if i % 2 == 0 { "approve" } else { "deny" };
                    let r = api(&t, "POST", &format!("/api/approvals/{id}/{verb}"), "");
                    (status(&r), verb)
                })
            })
            .collect();
        let results: Vec<(u16, &str)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let wins: Vec<&(u16, &str)> = results.iter().filter(|(c, _)| *c == 200).collect();
        assert_eq!(wins.len(), 1, "round {round}: {results:?}");
        assert!(
            results.iter().all(|(c, _)| *c == 200 || *c == 404),
            "{results:?}"
        );
        let want = if wins[0].1 == "approve" {
            "approved"
        } else {
            "denied"
        };
        assert_eq!(state(&p).as_deref(), Some(want), "round {round}");
    }
}

#[test]
fn a_connection_flood_does_not_wedge_the_server() {
    let t = start("flood");
    // more idle connections than the server serves at once
    let idle: Vec<TcpStream> = (0..48)
        .map(|_| TcpStream::connect(("127.0.0.1", t.port)).unwrap())
        .collect();
    // the idle ones are cut at the deadline (plus the 500 ms closing drain); after that the
    // server answers again
    std::thread::sleep(TIMEOUT + Duration::from_millis(1500));
    let start = Instant::now();
    let r = api(&t, "GET", "/api/approvals", "");
    assert_eq!(status(&r), 200, "{r}");
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(idle);
    assert_eq!(status(&api(&t, "GET", "/api/approvals", "")), 200);
}

#[test]
fn malformed_heads_are_refused() {
    let t = start("heads");
    let h = host(&t);
    let tok = t.token.clone();
    let cases: Vec<Vec<u8>> = vec![
        [b"GET /api/approvals HTTP/1.1\r\nHost: \xff\xfe\r\n\r\n".as_slice()].concat(),
        format!("GET /api/approvals HTTP/1.1\r\nHost: {h}\r\nX-DOS-Token: {tok}\0\r\n\r\n")
            .into_bytes(),
        format!("GET /api/approvals HTTP/1.1\r\nHost: {h}\r\nX Bad: 1\r\n\r\n").into_bytes(),
        format!("GET /api/approvals HTTP/1.1\r\nHost: {h}\r\nX-A: 1\r\n folded\r\n\r\n")
            .into_bytes(),
        format!("GET /api/approvals HTTP/1.1\r\nHost: {h}\r\nnocolon\r\n\r\n").into_bytes(),
        format!("GET  /api/approvals HTTP/1.1\r\nHost: {h}\r\n\r\n").into_bytes(),
        format!("GET /api/approvals HTTP/1.1 extra\r\nHost: {h}\r\n\r\n").into_bytes(),
        format!("GET /api/approvals HTTP/1.1\r\nHost: {h}\r\n: empty-name\r\n\r\n").into_bytes(),
    ];
    for c in cases {
        let r = raw(t.port, &c);
        assert_eq!(status(&r), 400, "{:?}: {r}", String::from_utf8_lossy(&c));
    }
    // bare LF never ends a head: it is never served (closed at the client's EOF here)
    let r = raw(
        t.port,
        format!("GET /api/approvals HTTP/1.1\nHost: {h}\nX-DOS-Token: {tok}\n\n").as_bytes(),
    );
    assert!(r.is_empty() || matches!(status(&r), 408 | 400), "{r}");
    // and without the EOF it runs into the deadline
    let mut s = TcpStream::connect(("127.0.0.1", t.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(
        format!("GET /api/approvals HTTP/1.1\nHost: {h}\nX-DOS-Token: {tok}\n\n").as_bytes(),
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(status(&String::from_utf8_lossy(&out)), 408);
    // userinfo or spaces in Host
    for bad in [format!("user@{h}"), format!("{h} x"), format!("{h}:1")] {
        let r = req(
            &t,
            "GET",
            "/api/approvals",
            &[("Host", &bad), ("X-DOS-Token", &tok)],
            "",
        );
        assert_eq!(status(&r), 403, "{bad}");
    }
    // a long path
    let long = format!("/{}", "a".repeat(300));
    assert_eq!(status(&api(&t, "GET", &long, "")), 400);
}

#[test]
fn only_get_and_post_and_no_cors_is_ever_granted() {
    let t = start("cors");
    for m in [
        "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "get", "CONNECT",
    ] {
        let r = req(
            &t,
            m,
            "/api/approvals",
            &[
                ("X-DOS-Token", &t.token),
                ("Origin", "http://evil.example"),
                ("Access-Control-Request-Method", "POST"),
            ],
            "",
        );
        assert_eq!(status(&r), 405, "{m}: {r}");
        assert!(
            !r.to_ascii_lowercase().contains("access-control-allow"),
            "{m}: {r}"
        );
    }
    let r = api(&t, "GET", "/api/approvals", "");
    assert!(
        !r.to_ascii_lowercase().contains("access-control-allow"),
        "{r}"
    );
}

#[test]
fn a_pipelined_second_request_is_not_served() {
    let t = start("pipeline");
    let p = plant(&t, "ask-pipe");
    let one = format!(
        "GET /api/approvals HTTP/1.1\r\nHost: {}\r\nX-DOS-Token: {}\r\n\r\n",
        host(&t),
        t.token
    );
    let two = format!(
        "POST /api/approvals/ask-pipe/approve HTTP/1.1\r\nHost: {}\r\nX-DOS-Token: {}\r\nContent-Length: 0\r\n\r\n",
        host(&t),
        t.token
    );
    let r = raw(t.port, format!("{one}{two}").as_bytes());
    assert_eq!(r.matches("HTTP/1.1 ").count(), 1, "{r}");
    assert_eq!(state(&p).as_deref(), Some("pending"));
    // and a body shorter than declared is a timeout, not a short read
    let r = raw(
        t.port,
        format!(
            "POST /api/approvals/ask-pipe/approve HTTP/1.1\r\nHost: {}\r\nX-DOS-Token: {}\r\nContent-Length: 20\r\n\r\n{{}}",
            host(&t),
            t.token
        )
        .as_bytes(),
    );
    // the half-close ends the body early: the connection is closed without an answer
    assert!(r.is_empty() || status(&r) == 408, "{r}");
    assert_eq!(state(&p).as_deref(), Some("pending"));
}

#[test]
fn windows_device_names_are_not_approval_ids() {
    let t = start("devices");
    for id in ["CON", "con", "NUL", "aux", "PRN", "COM1", "lpt9", "CONIN$"] {
        let start = Instant::now();
        let r = api(&t, "POST", &format!("/api/approvals/{id}/approve"), "");
        assert!(matches!(status(&r), 400), "{id}: {r}");
        assert!(start.elapsed() < Duration::from_secs(3), "{id} blocked");
        assert!(!dos_ui::approvals::valid_id(id), "{id}");
    }
    assert!(dos_ui::approvals::valid_id("COM10x"));
    assert!(dos_ui::approvals::valid_id("ask-0123abcd"));
}

#[test]
fn oversize_and_non_file_records_are_not_records() {
    let t = start("records");
    let dir = t.home.join("approvals");
    std::fs::create_dir_all(&dir).unwrap();
    let pad = "x".repeat(100 * 1024);
    std::fs::write(
        dir.join("ask-big.json"),
        format!(r#"{{"id":"ask-big","server":"s","tool":"t","reason":"{pad}","state":"pending","created_unix":1}}"#),
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("ask-dir.json")).unwrap();
    // a record whose id names another file
    std::fs::write(
        dir.join("ask-a.json"),
        r#"{"id":"ask-b","server":"s","tool":"t","reason":"r","state":"pending","created_unix":1}"#,
    )
    .unwrap();
    let listed = json(&api(&t, "GET", "/api/approvals", ""));
    assert_eq!(listed["pending"].as_array().unwrap().len(), 0, "{listed}");
    for id in ["ask-big", "ask-dir", "ask-b"] {
        let r = api(&t, "POST", &format!("/api/approvals/{id}/approve"), "");
        assert_eq!(status(&r), 404, "{id}: {r}");
    }
    assert!(
        std::fs::metadata(dir.join("ask-dir.json"))
            .unwrap()
            .is_dir()
    );
    assert!(
        !std::fs::read_to_string(dir.join("ask-big.json"))
            .unwrap()
            .contains("approved")
    );
}

#[test]
fn an_unreadable_learned_file_is_never_overwritten_and_nothing_changes() {
    let t = start("learned-broken");
    let learned = Home(t.home.clone()).learned();
    for broken in ["{ not json", "{}", r#"{"choices":[1]}"#] {
        std::fs::write(&learned, broken).unwrap();
        let p = plant(&t, "ask-l");
        let r = api(
            &t,
            "POST",
            "/api/approvals/ask-l/deny",
            r#"{"always":true}"#,
        );
        assert_eq!(status(&r), 500, "{broken}: {r}");
        assert_eq!(std::fs::read_to_string(&learned).unwrap(), broken);
        assert_eq!(state(&p).as_deref(), Some("pending"), "{broken}");
        // without `always` the one-time decision still works
        let r = api(&t, "POST", "/api/approvals/ask-l/deny", "");
        assert_eq!(status(&r), 200, "{r}");
        assert_eq!(state(&p).as_deref(), Some("denied"));
    }
    // an oversize learned file grants nothing and is not replaced
    let big = format!(
        r#"{{"choices":{{"*|srv|write_file":"allow"}},"pad":"{}"}}"#,
        "x".repeat(2 * 1024 * 1024)
    );
    std::fs::write(&learned, &big).unwrap();
    assert!(dos_ui::learned::load(&learned).is_empty());
    assert!(dos_ui::learned::record(&learned, "srv", "t", "deny").is_err());
    assert_eq!(std::fs::read_to_string(&learned).unwrap().len(), big.len());
    // empty server or tool, or another choice word, is never recorded
    let fresh = t.home.join("fresh.json");
    assert!(dos_ui::learned::record(&fresh, "", "t", "allow").is_err());
    assert!(dos_ui::learned::record(&fresh, "s", "", "allow").is_err());
    assert!(dos_ui::learned::record(&fresh, "s", "t", "maybe").is_err());
    assert!(!fresh.exists());
}

#[test]
fn the_key_file_never_leaks_through_audit_status() {
    let t = start("keyleak");
    write_log(&t.home, 1);
    let key = std::fs::read_to_string(Home(t.home.clone()).key()).unwrap();
    let r = api(&t, "GET", "/api/audit/status", "");
    assert!(!r.contains(key.trim()), "{r}");
    let r = api(&t, "GET", "/api/approvals", "");
    assert!(!r.contains(key.trim()), "{r}");
}
