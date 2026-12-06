//! A tiny in-process HTTP object store for anchor tests (GET and PUT, one thread).
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

/// What the server answers instead of its normal behaviour (0 = normal).
pub struct AnchorServer {
    pub base: String,
    pub objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// Non-zero: every request gets this status with body `oops`.
    pub force_status: Arc<AtomicU16>,
    /// When set, GET returns this body with 200 whatever was stored.
    pub garbage: Arc<Mutex<Option<Vec<u8>>>>,
    pub requests: Arc<Mutex<Vec<String>>>,
}

impl AnchorServer {
    pub fn start() -> AnchorServer {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let force_status = Arc::new(AtomicU16::new(0));
        let garbage: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let (o, f, g, r) = (
            objects.clone(),
            force_status.clone(),
            garbage.clone(),
            requests.clone(),
        );
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                let _ = handle(s, &o, &f, &g, &r);
            }
        });
        AnchorServer {
            base,
            objects,
            force_status,
            garbage,
            requests,
        }
    }

    pub fn url(&self, name: &str) -> String {
        format!("{}/anchors/{name}", self.base)
    }

    pub fn object(&self, name: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .unwrap()
            .get(&format!("/anchors/{name}"))
            .cloned()
    }

    pub fn set_object(&self, name: &str, body: Vec<u8>) {
        self.objects
            .lock()
            .unwrap()
            .insert(format!("/anchors/{name}"), body);
    }
}

fn handle(
    mut s: TcpStream,
    objects: &Mutex<HashMap<String, Vec<u8>>>,
    force: &AtomicU16,
    garbage: &Mutex<Option<Vec<u8>>>,
    requests: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut b)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&b[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    requests.lock().unwrap().push(head.clone());
    let mut lines = head.split("\r\n");
    let req = lines.next().unwrap_or_default().to_string();
    let mut parts = req.split(' ');
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let len: usize = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.trim().parse().unwrap())
        .unwrap_or(0);
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = s.read(&mut b)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&b[..n]);
    }
    let forced = force.load(Ordering::SeqCst);
    let (status, out): (u16, Vec<u8>) = if forced != 0 {
        (forced, b"oops".to_vec())
    } else if method == "GET" {
        if let Some(g) = garbage.lock().unwrap().clone() {
            (200, g)
        } else {
            match objects.lock().unwrap().get(&path) {
                Some(v) => (200, v.clone()),
                None => (404, b"not found".to_vec()),
            }
        }
    } else if method == "PUT" {
        objects.lock().unwrap().insert(path, body);
        (200, Vec::new())
    } else {
        (405, Vec::new())
    };
    let resp = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        out.len()
    );
    s.write_all(resp.as_bytes())?;
    s.write_all(&out)?;
    s.flush()
}
