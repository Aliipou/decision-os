//! Review round 1 of PR #18: RT-B1 (hard link inside the root to an outside file), a name
//! resolution that never returns, and a directory holding a name that is not UTF-8.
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
use std::net::{IpAddr, TcpListener};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn fs_broker(root: &Path) -> Broker {
    let m = verify_manifest(
        &seal(&fs_manifest(root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    Broker::open(m).unwrap()
}

#[test]
fn rt_b1_hard_links_are_refused_for_read_and_overwrite() {
    let sb = sandbox("hardlink");
    let p = sb.root.join("projects");
    std::fs::hard_link(&sb.secret, p.join("hl.txt")).unwrap();
    // An inside file with two inside names is refused too: the broker cannot tell where the
    // other name is.
    std::fs::write(p.join("twin1.txt"), b"in").unwrap();
    std::fs::hard_link(p.join("twin1.txt"), p.join("twin2.txt")).unwrap();
    let b = fs_broker(&sb.root);
    let k = Kernel::new();
    assert_eq!(
        refused(k.call(&b, "read_file", json!({"path": "projects/hl.txt"}))),
        "hard_link"
    );
    assert_eq!(
        refused(k.call(&b, "read_file", json!({"path": "projects/twin1.txt"}))),
        "hard_link"
    );
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "projects/hl.txt", "content": "pwned"})
        )),
        "hard_link"
    );
    sb.assert_outside_untouched();
    // A file with one name is still fine.
    assert_eq!(
        k.call(&b, "read_file", json!({"path": "projects/a.txt"}))
            .unwrap(),
        Output::Read(b"hello".to_vec())
    );
    // Removing the inside name removes only that name.
    assert_eq!(
        k.call(&b, "delete_file", json!({"path": "projects/hl.txt"}))
            .unwrap(),
        Output::Deleted
    );
    sb.assert_outside_untouched();
}

/// A resolver that does not answer within the grant's time limit.
struct Hang;
impl Resolver for Hang {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<IpAddr>> {
        std::thread::sleep(Duration::from_secs(4));
        Ok(vec!["127.0.0.1".parse().unwrap()])
    }
}

#[test]
fn name_resolution_is_bounded_by_the_deadline() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let m = verify_manifest(
        &seal(&http_manifest("api.test", port, true), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    let b = Broker::open(m).unwrap().with_resolver(Arc::new(Hang));
    let k = Kernel::new();
    let t = Instant::now();
    let e = refused(k.call(
        &b,
        "fetch",
        json!({"url": format!("http://api.test:{port}/")}),
    ));
    assert_eq!(e, "http");
    // timeout_ms is 800 in the test grant.
    assert!(
        t.elapsed() < Duration::from_millis(2000),
        "{:?}",
        t.elapsed()
    );
    l.set_nonblocking(true).unwrap();
    assert!(
        l.accept().is_err(),
        "a connection was made after the timeout"
    );
}

/// Creates a file whose name is not valid UTF-8 in `dir`; false if the filesystem refuses.
#[cfg(windows)]
fn make_non_utf8(dir: &Path) -> bool {
    use std::os::windows::ffi::OsStringExt;
    let name = std::ffi::OsString::from_wide(&[0xD800, u16::from(b'x')]);
    std::fs::write(dir.join(name), b"?").is_ok()
}

#[cfg(unix)]
fn make_non_utf8(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(b"\xffx");
    std::fs::write(dir.join(name), b"?").is_ok()
}

#[test]
fn a_non_utf8_name_is_skipped_and_counted_not_fatal() {
    let sb = sandbox("nonutf8");
    let p = sb.root.join("projects");
    if !make_non_utf8(&p) {
        eprintln!("SKIP: this filesystem refuses names that are not UTF-8");
        return;
    }
    let b = fs_broker(&sb.root);
    let k = Kernel::new();
    let out = k.call(&b, "list_dir", json!({"path": "projects"})).unwrap();
    assert_eq!(
        out,
        Output::PartialListing {
            names: vec!["a.txt".into()],
            skipped: 1
        }
    );
}
