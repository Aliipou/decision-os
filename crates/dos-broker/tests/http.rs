//! HTTP connector (`design/broker.md` 4): only `http://host:port` origins that are exactly in
//! the grant, only to addresses the broker resolved and checked itself, no redirects, bounded
//! sizes and time. Every URL that cannot be proven inside the grant refuses before any
//! connection is made.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
mod kernel;

use common::*;
use dos_broker::{Broker, Output, Resolver, verify_manifest};
use kernel::{Kernel, refused};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A local server: counts connections, records each request, answers with `reply(request)`.
struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
}

fn server(reply: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (h, r) = (Arc::clone(&hits), Arc::clone(&requests));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            // Read the head, then Content-Length bytes of body.
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let cl = text
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .map(|v| v.trim().parse::<usize>().unwrap())
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + cl {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            r.lock().unwrap().push(req.clone());
            let _ = s.write_all(&reply(&req));
        }
    });
    Server {
        port,
        hits,
        requests,
    }
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn broker_for(host: &str, port: u16, allow_loopback: bool) -> Broker {
    let m = verify_manifest(
        &seal(&http_manifest(host, port, allow_loopback), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    Broker::open(m).unwrap()
}

fn get(k: &Kernel, b: &Broker, url: &str) -> Result<Output, String> {
    k.call(b, "fetch", json!({ "url": url }))
}

#[test]
fn get_and_post_to_the_granted_origin() {
    let s = server(|req| {
        ok(if req.starts_with("POST") {
            "posted"
        } else {
            "hi"
        })
    });
    let b = broker_for("127.0.0.1", s.port, true);
    let k = Kernel::new();
    let url = format!("http://127.0.0.1:{}/x/y?q=1", s.port);
    assert_eq!(
        get(&k, &b, &url).unwrap(),
        Output::Http {
            status: 200,
            body: b"hi".to_vec()
        }
    );
    let r = k
        .call(&b, "post", json!({"url": url, "body": "data=1"}))
        .unwrap();
    assert_eq!(
        r,
        Output::Http {
            status: 200,
            body: b"posted".to_vec()
        }
    );
    let reqs = s.requests.lock().unwrap();
    assert!(
        reqs[0].starts_with("GET /x/y?q=1 HTTP/1.1\r\n"),
        "{}",
        reqs[0]
    );
    assert!(reqs[0].contains(&format!("\r\nHost: 127.0.0.1:{}\r\n", s.port)));
    assert!(reqs[0].contains("\r\nConnection: close\r\n"));
    assert!(reqs[1].starts_with("POST /x/y?q=1 HTTP/1.1\r\n"));
    assert!(reqs[1].ends_with("\r\n\r\ndata=1"), "{}", reqs[1]);
    drop(reqs);
    // A bare origin requests "/".
    get(&k, &b, &format!("http://127.0.0.1:{}", s.port)).unwrap();
    assert!(s.requests.lock().unwrap()[2].starts_with("GET / HTTP/1.1\r\n"));
}

#[test]
fn urls_outside_the_exact_origin_refuse_before_connecting() {
    let s = server(|_| ok("no"));
    let b = broker_for("127.0.0.1", s.port, true);
    let k = Kernel::new();
    let p = s.port;
    let other = if p == 65535 { p - 1 } else { p + 1 };
    let cases = [
        format!("https://127.0.0.1:{p}/"),
        format!("HTTP://127.0.0.1:{p}/"),
        format!("Http://127.0.0.1:{p}/"),
        format!("ftp://127.0.0.1:{p}/"),
        "file:///etc/passwd".to_string(),
        format!("127.0.0.1:{p}/"),
        format!("//127.0.0.1:{p}/"),
        format!("http:/127.0.0.1:{p}/"),
        format!("http:\\\\127.0.0.1:{p}/"),
        format!("http://127.0.0.1:{other}/"),
        "http://127.0.0.1/".to_string(),
        format!("http://localhost:{p}/"),
        format!("http://127.0.0.2:{p}/"),
        format!("http://127.1:{p}/"),
        format!("http://2130706433:{p}/"),
        format!("http://0x7f.0.0.1:{p}/"),
        format!("http://0177.0.0.1:{p}/"),
        format!("http://127.0.0.1.:{p}/"),
        format!("http://[::1]:{p}/"),
        format!("http://[::ffff:127.0.0.1]:{p}/"),
        format!("http://user@127.0.0.1:{p}/"),
        format!("http://user:pw@127.0.0.1:{p}/"),
        format!("http://127.0.0.1:{p}@evil.example/"),
        format!("http://evil.example#@127.0.0.1:{p}/"),
        format!("http://127.0.0.1:{p}/#frag"),
        format!("http://127.0.0.1:0{p}/"),
        format!("http://127.0.0.1:+{p}/"),
        format!("http://127.0.0.1:{p}0/"),
        "http://127.0.0.1:/".to_string(),
        format!("http://127.0.0.1:{p}/a b"),
        format!("http://127.0.0.1:{p}/a\r\nX-Injected: 1"),
        format!("http://127.0.0.1:{p}/a\nb"),
        format!("http://127.0.0.1:{p}\\@evil/"),
        format!("http://127.0.0.1%2e:{p}/"),
        format!("http://\u{ff11}27.0.0.1:{p}/"),
        format!("http://127.0.0.1:{p}/\u{e9}"),
        format!(" http://127.0.0.1:{p}/"),
        format!("http://127.0.0.1:{p}/ "),
        "".to_string(),
        "http://".to_string(),
        "http:///x".to_string(),
    ];
    for url in &cases {
        let e = refused(get(&k, &b, url));
        assert!(e == "bad_url" || e == "outside_grant", "{url:?}: {e}");
    }
    for args in [
        json!({}),
        json!({"url": 1}),
        json!({"url": null}),
        json!({"href": "x"}),
    ] {
        assert_eq!(refused(k.call(&b, "fetch", args)), "bad_argument");
    }
    assert_eq!(
        s.hits.load(Ordering::SeqCst),
        0,
        "a refused URL reached the server"
    );
}

#[test]
fn loopback_is_refused_unless_the_grant_allows_it() {
    let s = server(|_| ok("no"));
    let b = broker_for("127.0.0.1", s.port, false);
    let k = Kernel::new();
    assert_eq!(
        refused(get(&k, &b, &format!("http://127.0.0.1:{}/", s.port))),
        "outside_grant"
    );
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn redirects_are_returned_not_followed() {
    let target = server(|_| ok("followed"));
    let tp = target.port;
    let s = server(move |_| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{tp}/\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes()
    });
    let b = broker_for("127.0.0.1", s.port, true);
    let k = Kernel::new();
    let r = get(&k, &b, &format!("http://127.0.0.1:{}/", s.port)).unwrap();
    assert_eq!(
        r,
        Output::Http {
            status: 302,
            body: Vec::new()
        }
    );
    assert_eq!(target.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn size_and_time_limits_refuse() {
    let big = server(|_| ok(&"x".repeat(257)));
    let b = broker_for("127.0.0.1", big.port, true);
    let k = Kernel::new();
    assert_eq!(
        refused(get(&k, &b, &format!("http://127.0.0.1:{}/", big.port))),
        "too_large"
    );
    // No Content-Length: read to close, still bounded.
    let unbounded = server(|_| {
        let mut v = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        v.extend(std::iter::repeat_n(b'x', 100_000));
        v
    });
    let b2 = broker_for("127.0.0.1", unbounded.port, true);
    assert_eq!(
        refused(get(
            &k,
            &b2,
            &format!("http://127.0.0.1:{}/", unbounded.port)
        )),
        "too_large"
    );
    // Request body over the grant: refused before connecting.
    let s = server(|_| ok("no"));
    let b3 = broker_for("127.0.0.1", s.port, true);
    let r = k.call(
        &b3,
        "post",
        json!({"url": format!("http://127.0.0.1:{}/", s.port), "body": "y".repeat(65)}),
    );
    assert_eq!(refused(r), "too_large");
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);
    // A server slower than timeout_ms (800 ms).
    let slow = server(|_| {
        std::thread::sleep(Duration::from_millis(2500));
        ok("late")
    });
    let b4 = broker_for("127.0.0.1", slow.port, true);
    let t = std::time::Instant::now();
    assert_eq!(
        refused(get(&k, &b4, &format!("http://127.0.0.1:{}/", slow.port))),
        "http"
    );
    assert!(
        t.elapsed() < Duration::from_millis(2000),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn malformed_responses_refuse() {
    let k = Kernel::new();
    for reply in [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhi".to_vec(),
        b"garbage\r\n\r\n".to_vec(),
        b"HTTP/1.1 2000 OK\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\n".to_vec(),
        Vec::new(),
    ] {
        let s = server(move |_| reply.clone());
        let b = broker_for("127.0.0.1", s.port, true);
        let e = refused(get(&k, &b, &format!("http://127.0.0.1:{}/", s.port)));
        assert_eq!(e, "http");
    }
}

/// Resolves every host to fixed addresses and counts lookups.
struct Fixed(Vec<IpAddr>, AtomicUsize);
impl Resolver for Fixed {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<IpAddr>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.clone())
    }
}

fn with(addrs: &[&str], port: u16, allow_loopback: bool) -> (Broker, Arc<Fixed>) {
    let r = Arc::new(Fixed(
        addrs.iter().map(|a| a.parse().unwrap()).collect(),
        AtomicUsize::new(0),
    ));
    let b = broker_for("api.test", port, allow_loopback).with_resolver(r.clone());
    (b, r)
}

#[test]
fn every_resolved_address_must_be_allowed() {
    let s = server(|_| ok("no"));
    let k = Kernel::new();
    let url = format!("http://api.test:{}/", s.port);
    for addrs in [
        vec!["127.0.0.1"],
        vec!["10.0.0.1"],
        vec!["172.16.0.1"],
        vec!["192.168.1.1"],
        vec!["169.254.169.254"],
        vec!["100.64.0.1"],
        vec!["0.0.0.0"],
        vec!["255.255.255.255"],
        vec!["224.0.0.1"],
        vec!["240.0.0.1"],
        vec!["192.0.2.1"],
        vec!["198.18.0.1"],
        vec!["::1"],
        vec!["::"],
        vec!["fe80::1"],
        vec!["fc00::1"],
        vec!["fd00::1"],
        vec!["ff02::1"],
        vec!["2001:db8::1"],
        vec!["::ffff:127.0.0.1"],
        vec!["::ffff:10.0.0.1"],
        vec!["::127.0.0.1"],
        vec!["64:ff9b::7f00:1"],
        vec!["64:ff9b::a9fe:a9fe"],
        vec!["2002:7f00:1::1"],
        vec!["2002:a9fe:a9fe::1"],
        vec!["8.8.8.8", "127.0.0.1"],
        vec![],
    ] {
        let (b, r) = with(&addrs, s.port, false);
        assert_eq!(refused(get(&k, &b, &url)), "outside_grant", "{addrs:?}");
        assert!(r.1.load(Ordering::SeqCst) <= 1);
    }
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn the_connection_goes_to_the_checked_address_only() {
    let s = server(|_| ok("pinned"));
    let k = Kernel::new();
    // The name resolves (once) to loopback, which this grant allows: the request carries the
    // granted host name and goes to the address that was checked.
    let (b, r) = with(&["127.0.0.1"], s.port, true);
    let out = get(&k, &b, &format!("http://api.test:{}/p", s.port)).unwrap();
    assert_eq!(
        out,
        Output::Http {
            status: 200,
            body: b"pinned".to_vec()
        }
    );
    assert_eq!(r.1.load(Ordering::SeqCst), 1);
    assert!(s.requests.lock().unwrap()[0].contains(&format!("\r\nHost: api.test:{}\r\n", s.port)));
    // Host names in the URL are matched ASCII case-insensitively against the grant.
    get(&k, &b, &format!("http://API.Test:{}/p", s.port)).unwrap();
    // Subdomains and suffix tricks are not the origin.
    for h in ["x.api.test", "api.test.evil", "apiXtest", "api-test"] {
        assert_eq!(
            refused(get(&k, &b, &format!("http://{h}:{}/", s.port))),
            "outside_grant",
            "{h}"
        );
    }
}
