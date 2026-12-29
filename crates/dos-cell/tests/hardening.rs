//! Second round of shell hardening after review rv53: the signing window of `agree`, a log
//! changed by someone else, a live socket, and how long a flood of reconnecting clients of the
//! SAME user delays an honest one (measured; printed with `--show-output`). Unix only.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use dos_cell::{Approval, Cmd, TTL, delete_message, hex, render};
use ed25519_dalek::{Signer, SigningKey};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CELL: &str = "files";
const BIN: &str = env!("CARGO_BIN_EXE_dos-cell");

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

struct Tree {
    dir: PathBuf,
}

impl Tree {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("dch-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let t = Self { dir };
        for d in ["files", "run"] {
            fs::create_dir(t.p(d)).unwrap();
            fs::set_permissions(t.p(d), fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(t.p("files/f1"), "row 1\n").unwrap();
        let ali = hex(key(1).verifying_key().as_bytes());
        fs::write(t.p("people"), format!("ali {ali}\n")).unwrap();
        fs::write(t.p("titles"), "f1 ali\n").unwrap();
        fs::write(t.p("log"), "").unwrap();
        fs::write(t.p("log2"), "").unwrap();
        t
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn serve(&self, log: &str) -> Server {
        let sock = self.p("run/sock");
        let mut c = Command::new(BIN);
        c.arg("serve")
            .arg(CELL)
            .arg(self.p("files"))
            .arg(self.p(log));
        c.arg(self.p("people")).arg(self.p("titles")).arg(&sock);
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Server {
            child: c.spawn().unwrap(),
            sock,
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Server {
    child: Child,
    sock: PathBuf,
}

impl Server {
    /// Ok once a connect works; Err with the exit status if the cell stopped first.
    fn ready(&mut self) -> Result<(), ExitStatus> {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Err(status);
            }
            let is_sock = fs::symlink_metadata(&self.sock).is_ok_and(|m| m.file_type().is_socket());
            if is_sock && UnixStream::connect(&self.sock).is_ok() {
                return Ok(());
            }
            sleep(Duration::from_millis(20));
        }
        panic!("the cell neither served nor stopped within 10 s");
    }

    fn exited_within(&mut self, d: Duration) -> Option<ExitStatus> {
        let end = Instant::now() + d;
        while Instant::now() < end {
            if let Some(s) = self.child.try_wait().unwrap() {
                return Some(s);
            }
            sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn send(sock: &Path, line: &str) -> String {
    let Ok(mut s) = UnixStream::connect(sock) else {
        return String::new();
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(format!("{line}\n").as_bytes());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn yes(seq: u64) -> String {
    let a = Approval {
        id: "f1".into(),
        seq,
        exp: now() + 600,
    };
    let sig = key(1).sign(&delete_message(CELL, &a)).to_bytes();
    render(&Cmd::Delete(a, vec![sig]))
}

/// `agree` signs only an approval the kernel will honour now: expiring in the future, and no
/// more than TTL from now. A longer one would lie dormant and come alive later.
#[test]
fn agree_signs_only_inside_the_window() {
    let t = Tree::new();
    let secret = t.p("me.key");
    let out = Command::new(BIN)
        .arg("keygen")
        .arg(&secret)
        .output()
        .unwrap();
    assert!(out.status.success());
    let agree = |exp: u64| {
        let mut c = Command::new(BIN);
        c.arg("agree").arg(&secret).arg(CELL).arg("f1").arg("0");
        c.arg(exp.to_string());
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"f1\n").unwrap();
        child.wait_with_output().unwrap()
    };
    let t0 = now();
    for (exp, why) in [
        (t0 + TTL + 120, "longer than TTL"),
        (t0 + 10 * TTL, "far in the future"),
        (t0.saturating_sub(1), "already expired"),
    ] {
        let out = agree(exp);
        assert!(!out.status.success(), "{why}: signed");
        assert!(out.stdout.is_empty(), "{why}: printed a signature");
    }
    let out = agree(t0 + 60);
    assert!(out.status.success(), "a normal approval was refused");
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim_end().len(), 128);
}

/// The cell is the only writer of its log. If the log grows behind its back, the cell stops
/// rather than append after (or cut back over) somebody else's bytes; nothing is deleted.
#[test]
fn a_log_changed_behind_the_cells_back_stops_it() {
    let t = Tree::new();
    let mut s = t.serve("log");
    s.ready().unwrap();
    let mut log = OpenOptions::new().append(true).open(t.p("log")).unwrap();
    log.write_all(b"list\n").unwrap();
    drop(log);
    let reply = send(&s.sock, &yes(0));
    assert!(reply.is_empty() || reply == "no\n", "{reply:?}");
    let status = s.exited_within(Duration::from_secs(5));
    assert!(status.is_some_and(|st| !st.success()), "the cell must stop");
    assert!(t.p("files/f1").exists(), "nothing deleted");
}

/// A second cell (with its own log) pointed at the socket of a live one does not unlink it.
#[test]
fn a_live_socket_is_not_taken_over() {
    let t = Tree::new();
    let mut a = t.serve("log");
    a.ready().unwrap();
    let mut b = t.serve("log2");
    assert!(b.ready().is_err(), "a second cell took over a live socket");
    assert_eq!(
        send(&a.sock, "list"),
        "f1 0 ali\n",
        "the first cell is cut off"
    );
}

/// 96 clients of the same user reconnect as soon as they are closed and never send a line.
/// 20 honest `list`s one after the other, each retried until answered: how long each takes.
#[test]
fn a_same_user_reconnect_flood_is_bounded() {
    let t = Tree::new();
    let mut s = t.serve("log");
    s.ready().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flood: Vec<_> = (0..96)
        .map(|_| {
            let (flag, sock) = (Arc::clone(&stop), s.sock.clone());
            std::thread::spawn(move || {
                while !flag.load(Ordering::SeqCst) {
                    if let Ok(mut c) = UnixStream::connect(&sock) {
                        let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = c.read(&mut [0u8; 8]);
                    }
                }
            })
        })
        .collect();
    sleep(Duration::from_millis(500));
    let mut waits = Vec::new();
    for _ in 0..20 {
        let (t0, mut tries) = (Instant::now(), 0u32);
        loop {
            tries += 1;
            if send(&s.sock, "list") == "f1 0 ali\n" || t0.elapsed() > Duration::from_secs(8) {
                break;
            }
        }
        waits.push((t0.elapsed(), tries));
    }
    stop.store(true, Ordering::SeqCst);
    for f in flood {
        f.join().unwrap();
    }
    let mut ms: Vec<u128> = waits.iter().map(|(d, _)| d.as_millis()).collect();
    ms.sort_unstable();
    let most_tries = waits.iter().map(|(_, n)| *n).max().unwrap();
    println!(
        "same-user flood of 96: honest list waits in ms, sorted: {ms:?}; most tries: {most_tries}"
    );
    assert!(ms[19] < 4000, "an honest list waited {} ms", ms[19]);
}
