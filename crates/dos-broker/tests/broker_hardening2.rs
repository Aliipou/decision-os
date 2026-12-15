//! Review round 2 of PR #18: response heads that could hide a header (RT2-2) and the cap
//! on resolver threads (RT2-1).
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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn serve_once_each(reply: Vec<u8>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(&reply);
        }
    });
    port
}

fn http_broker(host: &str, port: u16) -> Broker {
    let m = verify_manifest(
        &seal(&http_manifest(host, port, true), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    Broker::open(m).unwrap()
}

#[test]
fn heads_that_could_hide_a_header_refuse() {
    let k = Kernel::new();
    for reply in [
        &b"HTTP/1.1 200 OK\r\nX: a\nTransfer-Encoding: chunked\r\n\r\nhi"[..],
        b"HTTP/1.1 200 OK\r\nX: a\rContent-Length: 0\r\n\r\nhi",
        b"HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nX: a\r\n Transfer-Encoding: chunked\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nX: a\r\n\tmore\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nX: a\x00b\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nX: \x7f\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nX: caf\xc3\xa9\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\n: empty\r\n\r\nhi",
        b"HTTP/1.1 200 OK\r\nX(y): 1\r\n\r\nhi",
    ] {
        let port = serve_once_each(reply.to_vec());
        let b = http_broker("127.0.0.1", port);
        let e = refused(k.call(
            &b,
            "fetch",
            json!({"url": format!("http://127.0.0.1:{port}/")}),
        ));
        assert_eq!(e, "http", "{:?}", String::from_utf8_lossy(reply));
    }
    // A clean head with a tab in a value is still fine.
    let port =
        serve_once_each(b"HTTP/1.1 200 OK\r\nX: a\tb\r\nContent-Length: 2\r\n\r\nhi".to_vec());
    let b = http_broker("127.0.0.1", port);
    assert_eq!(
        k.call(
            &b,
            "fetch",
            json!({"url": format!("http://127.0.0.1:{port}/")})
        )
        .unwrap(),
        Output::Http {
            status: 200,
            body: b"hi".to_vec()
        }
    );
}

/// Blocks until released; counts how many lookups were ever started.
struct Stuck {
    started: Arc<AtomicUsize>,
    release: Arc<AtomicBool>,
}
impl Resolver for Stuck {
    fn resolve(&self, _h: &str, _p: u16) -> std::io::Result<Vec<IpAddr>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        while !self.release.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(std::io::Error::other("released"))
    }
}

#[test]
fn resolver_threads_are_capped_and_freed_when_they_end() {
    let mut m = http_manifest("stuck.test", 80, false);
    m["grant"]["timeout_ms"] = json!(5);
    let started = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(AtomicBool::new(false));
    let m = verify_manifest(&seal(&m, &owner()), &owner().verifying_key()).unwrap();
    let b = Broker::open(m).unwrap().with_resolver(Arc::new(Stuck {
        started: started.clone(),
        release: release.clone(),
    }));
    let k = Kernel::new();
    let t = Instant::now();
    for _ in 0..100 {
        assert_eq!(
            refused(k.call(&b, "fetch", json!({"url": "http://stuck.test/"}))),
            "http"
        );
    }
    // Other tests in this binary may hold slots too; the cap is 16 for the process.
    assert!(
        started.load(Ordering::SeqCst) <= 16,
        "{}",
        started.load(Ordering::SeqCst)
    );
    assert!(t.elapsed() < Duration::from_secs(10));
    // Once the stuck lookups end, their slots come back.
    release.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    let before = started.load(Ordering::SeqCst);
    release.store(false, Ordering::SeqCst);
    let r = k.call(&b, "fetch", json!({"url": "http://stuck.test/"}));
    // The lookup thread may start after the 5 ms deadline has already refused the call; give
    // it a bounded moment to show up.
    let t = Instant::now();
    while started.load(Ordering::SeqCst) == before && t.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        started.load(Ordering::SeqCst),
        before + 1,
        "slot was not returned: {r:?}"
    );
    release.store(true, Ordering::SeqCst);
}
