//! The shell (`src/main.rs`) as a real process on a real Unix socket: the review findings on
//! directory permissions, a failed log write, and slow clients. Linux only, run as an ordinary
//! user (no root needed). The fault hooks (`DOS_CELL_FAIL_*`) exist only in debug builds, which
//! is what `cargo test` runs.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use dos_cell::{Approval, Cmd, delete_message, hex, render};
use ed25519_dalek::{Signer, SigningKey};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CELL: &str = "files";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

/// A fresh directory tree: `files/` (the root, 0700, holding `f1`), `run/` (the socket dir,
/// 0700), the people, titles and log files. Removed on drop.
struct Tree {
    dir: PathBuf,
}

impl Tree {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("dcs-{}-{n}", std::process::id()));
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
        t
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn serve(&self, root: &str, run: &str, env: &[(&str, &str)]) -> Server {
        let sock = self.p(run).join("sock");
        let mut c = Command::new(env!("CARGO_BIN_EXE_dos-cell"));
        c.arg("serve")
            .arg(CELL)
            .arg(self.p(root))
            .arg(self.p("log"));
        c.arg(self.p("people")).arg(self.p("titles")).arg(&sock);
        c.envs(env.iter().copied());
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
    /// Ok once the socket is there; Err with the exit status if the cell stopped first.
    fn ready(&mut self) -> Result<(), ExitStatus> {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Err(status);
            }
            let is_sock = fs::symlink_metadata(&self.sock).is_ok_and(|m| m.file_type().is_socket());
            // The socket file appears at bind(), a moment before listen(): wait for a connect.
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

    fn send(&self, line: &str) -> String {
        let mut s = UnixStream::connect(&self.sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(format!("{line}\n").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `delete f1 SEQ EXP SIG`, signed by ali.
fn yes(seq: u64) -> String {
    let a = Approval {
        id: "f1".into(),
        seq,
        exp: now() + 600,
    };
    let sig = key(1).sign(&delete_message(CELL, &a)).to_bytes();
    render(&Cmd::Delete(a, vec![sig]))
}

// ---- 1. the root and socket directories -------------------------------------------------------

fn refused(t: &Tree, root: &str, run: &str, why: &str) {
    let mut s = t.serve(root, run, &[]);
    match s.ready() {
        Err(status) => assert!(!status.success(), "{why}: stopped, but with success"),
        Ok(()) => panic!("{why}: the cell served"),
    }
}

#[test]
fn a_root_others_can_write_is_refused() {
    for mode in [0o777, 0o770, 0o720, 0o702, 0o1777] {
        let t = Tree::new();
        fs::set_permissions(t.p("files"), fs::Permissions::from_mode(mode)).unwrap();
        refused(&t, "files", "run", &format!("root mode {mode:o}"));
        assert!(t.p("files/f1").exists());
    }
}

#[test]
fn a_socket_dir_others_can_write_is_refused() {
    for mode in [0o777, 0o770, 0o730, 0o1777] {
        let t = Tree::new();
        fs::set_permissions(t.p("run"), fs::Permissions::from_mode(mode)).unwrap();
        refused(&t, "files", "run", &format!("socket dir mode {mode:o}"));
        assert!(!t.p("run/sock").exists(), "no socket in a refused dir");
    }
}

#[test]
fn symlinked_dirs_are_refused() {
    let t = Tree::new();
    symlink(t.p("files"), t.p("files-link")).unwrap();
    refused(&t, "files-link", "run", "root is a symlink");
    symlink(t.p("run"), t.p("run-link")).unwrap();
    refused(&t, "files", "run-link", "socket dir is a symlink");
}

/// Only a stale socket is cleared at the socket path; anything else there stays and the cell
/// refuses to start.
#[test]
fn something_else_at_the_socket_path_is_kept() {
    let t = Tree::new();
    fs::write(t.p("run/sock"), "not a socket").unwrap();
    refused(&t, "files", "run", "a regular file at the socket path");
    assert_eq!(fs::read_to_string(t.p("run/sock")).unwrap(), "not a socket");
}

#[test]
fn a_tight_setup_serves_and_a_stale_socket_is_replaced() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[]);
    s.ready().unwrap();
    assert_eq!(s.send("list"), "f1 0 ali\n");
    drop(s); // killed: its socket file stays behind
    assert!(t.p("run/sock").exists());
    let mut s = t.serve("files", "run", &[]);
    s.ready().unwrap();
    assert_eq!(s.send("list"), "f1 0 ali\n");
}

/// The root checked at start is the one used: swapping the ROOT path for a symlink to another
/// directory afterwards does not redirect the deletion there.
#[test]
fn the_deletion_uses_the_checked_directory() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[]);
    s.ready().unwrap();
    fs::rename(t.p("files"), t.p("moved")).unwrap();
    fs::create_dir(t.p("victim")).unwrap();
    fs::write(t.p("victim/f1"), "someone else's\n").unwrap();
    symlink(t.p("victim"), t.p("files")).unwrap();
    assert_eq!(s.send(&yes(0)), "deleted\n");
    assert!(!t.p("moved/f1").exists(), "the checked root's file is gone");
    assert!(
        t.p("victim/f1").exists(),
        "the file behind the swapped path is kept"
    );
}

// ---- 2. a failed log write ---------------------------------------------------------------------

fn log_lines(t: &Tree) -> Vec<u8> {
    fs::read(t.p("log")).unwrap()
}

/// The first log write puts half an entry on disk and fails. The cell cuts the log back to its
/// last whole line, the number stays unspent, the file stays, and work goes on: the same
/// approval then works, and a restart finds a sound log.
#[test]
fn a_failed_write_is_cut_back_and_work_goes_on() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[("DOS_CELL_FAIL_WRITES", "1")]);
    s.ready().unwrap();
    let a = yes(0);
    assert_eq!(s.send(&a), "no\n");
    assert!(
        t.p("files/f1").exists(),
        "nothing deleted without its log entry"
    );
    assert_eq!(log_lines(&t), b"", "no half entry left in the log");
    assert_eq!(s.send("list"), "f1 0 ali\n", "the number is not spent");
    assert_eq!(s.send(&a), "deleted\n");
    let log = log_lines(&t);
    assert_eq!(log, format!("{a}\n").as_bytes());
    drop(s);
    fs::write(t.p("files/f1"), "back\n").unwrap();
    let mut s = t.serve("files", "run", &[]);
    s.ready()
        .expect("a restart after a failed write finds a sound log");
    assert_eq!(s.send("list"), "f1 1 ali\n");
    assert_eq!(s.send(&a), "no\n", "the approval stays used up");
}

/// Two failed writes in a row, then a good one: the log holds exactly the good entry.
#[test]
fn several_failed_writes_leave_no_trace() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[("DOS_CELL_FAIL_WRITES", "2")]);
    s.ready().unwrap();
    let a = yes(0);
    assert_eq!(s.send(&a), "no\n");
    assert_eq!(s.send(&a), "no\n");
    assert_eq!(s.send(&a), "deleted\n");
    assert_eq!(log_lines(&t), format!("{a}\n").as_bytes());
}

/// If the log cannot be cut back either, the cell stops instead of serving on a broken log.
#[test]
fn a_log_that_cannot_be_repaired_stops_the_cell() {
    let t = Tree::new();
    let env = [("DOS_CELL_FAIL_WRITES", "1"), ("DOS_CELL_FAIL_REPAIR", "1")];
    let mut s = t.serve("files", "run", &env);
    s.ready().unwrap();
    let a = yes(0);
    let reply = s.send(&a);
    assert!(reply.is_empty() || reply == "no\n", "{reply:?}");
    let status = s.exited_within(Duration::from_secs(5));
    assert!(status.is_some_and(|st| !st.success()), "the cell must stop");
    assert!(t.p("files/f1").exists());
    // A restart drops the half entry at the end, as it always has, and serves.
    let mut s = t.serve("files", "run", &[]);
    s.ready().unwrap();
    assert_eq!(s.send(&a), "deleted\n");
}

// ---- 3. slow clients ---------------------------------------------------------------------------

/// Five clients that start a line and never finish it do not hold up a sixth one's `list`:
/// it is answered at once, not after the slow ones time out one by one.
#[test]
fn slow_clients_do_not_stall_others() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[]);
    s.ready().unwrap();
    let slow: Vec<UnixStream> = (0..5)
        .map(|_| {
            let mut c = UnixStream::connect(&s.sock).unwrap();
            c.write_all(b"li").unwrap();
            c
        })
        .collect();
    sleep(Duration::from_millis(100));
    let t0 = Instant::now();
    assert_eq!(s.send("list"), "f1 0 ali\n");
    let took = t0.elapsed();
    assert!(took < Duration::from_millis(1500), "list took {took:?}");
    // The slow ones are cut off after their 2 s, with a no.
    for mut c in slow {
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        assert!(out.is_empty() || out == "no\n", "{out:?}");
    }
}

/// A client that trickles one byte at a time is still cut off 2 s after it connected.
#[test]
fn a_trickling_client_is_cut_off_after_two_seconds() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[]);
    s.ready().unwrap();
    let mut c = UnixStream::connect(&s.sock).unwrap();
    let t0 = Instant::now();
    let mut cut = false;
    for _ in 0..40 {
        if c.write_all(b"l").is_err() {
            cut = true;
            break;
        }
        sleep(Duration::from_millis(100));
    }
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    assert!(cut || out == "no\n" || out.is_empty());
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert!(Path::new(&s.sock).exists());
}
