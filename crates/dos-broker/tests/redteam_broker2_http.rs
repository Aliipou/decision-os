//! Red-team round 2: slowloris against the deadline, resolver thread exhaustion, smuggling.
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
use kernel::Kernel;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

fn broker_with(m: serde_json::Value, r: Option<Arc<dyn Resolver>>) -> Broker {
    let m = verify_manifest(&seal(&m, &owner()), &owner().verifying_key()).unwrap();
    let b = Broker::open(m).unwrap();
    match r {
        Some(r) => b.with_resolver(r),
        None => b,
    }
}

/// A server that sends one byte every 50 ms forever: the whole call must still end near the
/// grant's timeout (800 ms), not run for as long as the server keeps dribbling.
#[test]
fn slowloris_response_ends_at_the_deadline() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-A: ");
                for _ in 0..200 {
                    if s.write_all(b"a").is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
        }
    });
    let b = broker_with(http_manifest("127.0.0.1", port, true), None);
    let k = Kernel::new();
    let t = Instant::now();
    let r = k.call(
        &b,
        "fetch",
        json!({"url": format!("http://127.0.0.1:{port}/")}),
    );
    let took = t.elapsed();
    assert!(r.is_err(), "{r:?}");
    assert!(
        took < Duration::from_millis(1500),
        "took {took:?} for an 800 ms grant"
    );
}

/// A body-less response with a bare-LF header block must not be accepted as a body.
#[test]
fn bare_lf_head_is_not_turned_into_a_body() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(
                b"HTTP/1.1 200 OK\r\nX: a\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            );
        }
    });
    let b = broker_with(http_manifest("127.0.0.1", port, true), None);
    let k = Kernel::new();
    let r = k.call(
        &b,
        "fetch",
        json!({"url": format!("http://127.0.0.1:{port}/")}),
    );
    // A chunked framing smuggled behind a bare LF must not come back as the body.
    assert!(
        !matches!(r, Ok(Output::Http { ref body, .. }) if body.starts_with(b"5\r\nhello")),
        "chunk framing returned as body: {r:?}"
    );
}

struct Hang {
    live: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}
impl Resolver for Hang {
    fn resolve(&self, _h: &str, _p: u16) -> std::io::Result<Vec<IpAddr>> {
        let n = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(n, Ordering::SeqCst);
        let (m, c) = &*self.gate;
        let mut open = m.lock().unwrap();
        while !*open {
            open = c.wait(open).unwrap();
        }
        self.live.fetch_sub(1, Ordering::SeqCst);
        Err(std::io::Error::other("released"))
    }
}

/// Every call whose lookup hangs leaves a thread behind; with no cap a stream of calls
/// (each needs only a fresh token) piles up threads without bound.
#[test]
fn hanging_resolutions_are_bounded() {
    let mut m = http_manifest("slow.test", 80, false);
    m["grant"]["timeout_ms"] = json!(5);
    let live = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let b = broker_with(
        m,
        Some(Arc::new(Hang {
            live: live.clone(),
            peak: peak.clone(),
            gate: gate.clone(),
        })),
    );
    let k = Kernel::new();
    for _ in 0..300 {
        let _ = k.call(&b, "fetch", json!({"url": "http://slow.test/"}));
    }
    std::thread::sleep(Duration::from_millis(200));
    let hung = live.load(Ordering::SeqCst);
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert!(
        hung <= 64,
        "{hung} resolver threads are stuck after 300 calls"
    );
}
