//! Review of PR #53, the shell (`src/main.rs`). Each test states what the README promises.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use dos_cell::{Approval, Cmd, delete_message, hex, render, withdraw_message};
use ed25519_dalek::{Signer, SigningKey};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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

struct Tree {
    dir: PathBuf,
}

impl Tree {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("rv53-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let t = Self { dir };
        t.dir_0700("files");
        t.dir_0700("run");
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

    fn dir_0700(&self, rel: &str) {
        fs::create_dir(self.p(rel)).unwrap();
        fs::set_permissions(self.p(rel), fs::Permissions::from_mode(0o700)).unwrap();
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
    /// True once it serves, false if the cell stopped (refused to start).
    fn ready(&mut self) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if self.child.try_wait().unwrap().is_some() {
                return false;
            }
            let is_sock = fs::symlink_metadata(&self.sock).is_ok_and(|m| m.file_type().is_socket());
            if is_sock && UnixStream::connect(&self.sock).is_ok() {
                return true;
            }
            sleep(Duration::from_millis(20));
        }
        panic!("the cell neither served nor stopped within 10 s");
    }

    fn send(&self, line: &str) -> String {
        try_send(&self.sock, line)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A connection the cell closes early is an empty reply, not a panic.
fn try_send(sock: &Path, line: &str) -> String {
    let Ok(mut s) = UnixStream::connect(sock) else {
        return String::new();
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let _ = s.write_all(format!("{line}\n").as_bytes());
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn yes_for(id: &str, seq: u64) -> String {
    let a = Approval {
        id: id.into(),
        seq,
        exp: now() + 600,
    };
    let sig = key(1).sign(&delete_message(CELL, &a)).to_bytes();
    render(&Cmd::Delete(a, vec![sig]))
}

/// A second `serve` on the same LOG, while the first is alive. `None` if the cell refused it.
fn second(t: &Tree) -> Option<Server> {
    t.dir_0700("run2");
    let mut s = t.serve("files", "run2", &[]);
    s.ready().then_some(s)
}

/// "A yes can be taken back." Two cells on one log each keep their own count.
#[test]
fn a_withdrawn_yes_is_dead_at_a_second_cell_on_the_same_log() {
    let t = Tree::new();
    let mut s1 = t.serve("files", "run", &[]);
    assert!(s1.ready());
    let Some(s2) = second(&t) else { return };
    let approval = yes_for("f1", 0);
    let sig = key(1).sign(&withdraw_message(CELL, "f1", 0)).to_bytes();
    let back = render(&Cmd::Withdraw("f1".into(), 0, "ali".into(), sig));
    assert_eq!(s1.send(&back), "withdrawn\n");
    assert_eq!(s2.send(&approval), "no\n", "a withdrawn approval deleted");
    assert!(t.p("files/f1").exists());
}

/// "A yes works once, crashes included." The first cell cuts the log back to ITS OWN length,
/// which erases the entry the second cell wrote.
#[test]
fn a_cut_back_does_not_erase_another_cells_spent_number() {
    let t = Tree::new();
    fs::write(t.p("files/f2"), "row 2\n").unwrap();
    fs::write(t.p("titles"), "f1 ali\nf2 ali\n").unwrap();
    let mut s1 = t.serve("files", "run", &[("DOS_CELL_FAIL_WRITES", "1")]);
    assert!(s1.ready());
    let Some(s2) = second(&t) else { return };
    let used = yes_for("f1", 0);
    assert_eq!(s2.send(&used), "deleted\n");
    // the write fails (disk full) and s1 "cuts the log back"
    assert_eq!(s1.send(&yes_for("f2", 0)), "no\n");
    drop(s1);
    drop(s2);
    fs::write(t.p("files/f1"), "restored from backup\n").unwrap();
    let mut s = t.serve("files", "run", &[]);
    assert!(s.ready());
    assert_eq!(
        s.send(&used),
        "no\n",
        "a used approval deleted a second time"
    );
}

/// README: `serve` refuses a ROOT that is a symlink. With a trailing slash `O_NOFOLLOW` does
/// not apply to the link.
#[test]
fn a_symlinked_root_with_a_trailing_slash_is_refused() {
    let t = Tree::new();
    symlink(t.p("files"), t.p("files-link")).unwrap();
    let mut s = t.serve("files-link/", "run", &[]);
    assert!(!s.ready(), "the cell served a symlinked ROOT");
}

/// A setup with a `list` reply of about 2 MB: 4000 things, eight holders with long names.
fn big(t: &Tree) {
    let names: Vec<String> = (1..=8u8)
        .map(|n| format!("{n}{}", "p".repeat(63)))
        .collect();
    let mut people = String::new();
    for (n, name) in (1..=8u8).zip(&names) {
        let k = hex(key(n).verifying_key().as_bytes());
        people += &format!("{name} {k}\n");
    }
    let mut titles = String::new();
    for i in 0..4000 {
        let id = format!("f{i:063}");
        fs::write(t.p("files").join(&id), "x").unwrap();
        titles += &format!("{id} {}\n", names.join(" "));
    }
    fs::write(t.p("people"), people).unwrap();
    fs::write(t.p("titles"), titles).unwrap();
}

/// README: "each client gets 2 s to send its line and 2 s to take the reply ... a flood of
/// clients can delay others by up to about 4 s, not stop them." The write timeout is per
/// `write` call, so 32 clients that sip their reply keep all 32 places.
#[test]
fn slow_readers_cannot_lock_everybody_out() {
    let t = Tree::new();
    big(&t);
    let mut s = t.serve("files", "run", &[]);
    assert!(s.ready());
    let mut slow: Vec<UnixStream> = (0..32)
        .map(|_| {
            let mut c = UnixStream::connect(&s.sock).unwrap();
            c.write_all(b"list\n").unwrap();
            c.set_nonblocking(true).unwrap();
            c
        })
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let sipper = std::thread::spawn(move || {
        let mut buf = vec![0u8; 48 * 1024];
        while !flag.load(Ordering::SeqCst) {
            for c in &mut slow {
                let _ = c.read(&mut buf);
            }
            sleep(Duration::from_millis(500));
        }
    });
    sleep(Duration::from_secs(8)); // twice the promised 4 s
    let end = Instant::now() + Duration::from_secs(6);
    let mut got = 0;
    while got == 0 && Instant::now() < end {
        got = try_send(&s.sock, "list").len();
        sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::SeqCst);
    sipper.join().unwrap();
    assert!(
        got > 0,
        "no list for another client 8 to 14 s after the slow ones connected"
    );
}

/// Same claim, without reading tricks: clients that connect again as soon as they are cut off.
#[test]
fn a_flood_of_reconnects_cannot_stop_others() {
    let t = Tree::new();
    let mut s = t.serve("files", "run", &[]);
    assert!(s.ready());
    let stop = Arc::new(AtomicBool::new(false));
    let flood: Vec<_> = (0..96)
        .map(|_| {
            let (flag, sock) = (Arc::clone(&stop), s.sock.clone());
            std::thread::spawn(move || {
                while !flag.load(Ordering::SeqCst) {
                    if let Ok(mut c) = UnixStream::connect(&sock) {
                        let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = c.read(&mut [0u8; 8]); // held until the cell closes it
                    }
                }
            })
        })
        .collect();
    sleep(Duration::from_millis(500));
    let mut waits = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let mut ok = false;
        while !ok && t0.elapsed() < Duration::from_secs(8) {
            ok = try_send(&s.sock, "list") == "f1 0 ali\n";
            sleep(Duration::from_millis(20));
        }
        waits.push((ok, t0.elapsed()));
    }
    stop.store(true, Ordering::SeqCst);
    for f in flood {
        f.join().unwrap();
    }
    assert!(
        waits.iter().all(|(ok, _)| *ok),
        "an honest client retrying for 8 s was not answered: {waits:?}"
    );
}
