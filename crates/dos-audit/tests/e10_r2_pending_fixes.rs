//! E10 round 2 fixes (R2-1, R2-2): anything planted at `<log>.pending` is refused, never
//! written through, and a failed append always leaves no entry in the log.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dos_audit::*;
use dos_core::store::{AuditSink, StoreError};

const SECRET: [u8; 32] = [7u8; 32];

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("e10-r2fix-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn pending(p: &Path) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(".pending");
    PathBuf::from(o)
}

fn lines(p: &Path) -> usize {
    std::fs::read_to_string(p).unwrap().lines().count()
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ok,
    FailBeforeStore,
    FailAfterStore,
}

#[derive(Clone)]
struct Ctl {
    head: Arc<Mutex<Option<Head>>>,
    mode: Arc<Mutex<Mode>>,
}

impl Ctl {
    fn new() -> Ctl {
        Ctl {
            head: Arc::default(),
            mode: Arc::new(Mutex::new(Mode::Ok)),
        }
    }
    fn set(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }
}

impl AnchorSink for Ctl {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        let mode = *self.mode.lock().unwrap();
        match mode {
            Mode::FailBeforeStore => Err(StoreError::Unavailable),
            Mode::FailAfterStore => {
                *self.head.lock().unwrap() = Some(head.clone());
                Err(StoreError::Unavailable)
            }
            Mode::Ok => {
                *self.head.lock().unwrap() = Some(head.clone());
                Ok(())
            }
        }
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        Ok(self.head.lock().unwrap().clone())
    }
}

/// One entry written, then the next publish fails; returns the sink and the anchor.
fn one_entry(p: &Path) -> (FileSink, Ctl) {
    let c = Ctl::new();
    let s = FileSink::open_with_anchor(p, &SECRET, Some(Box::new(c.clone()))).unwrap();
    s.append(b"{\"n\":0}").unwrap();
    (s, c)
}

/// After a planted `.pending`, a failed publish returns Err, leaves no entry, and the
/// victim (if any) is untouched.
fn assert_fails_closed(p: &Path, s: &FileSink, c: &Ctl, victim: Option<&Path>) {
    c.set(Mode::FailBeforeStore);
    assert!(s.append(b"{\"n\":1}").is_err());
    assert_eq!(lines(p), 1, "Err but the entry is in the log");
    if let Some(v) = victim {
        assert_eq!(std::fs::read(v).unwrap(), b"precious", "victim overwritten");
    }
    // Once publishing works again the log continues (the planted name is left alone).
    c.set(Mode::Ok);
    assert_eq!(s.append(b"{\"n\":2}").unwrap().seq, 1);
}

#[test]
fn r2_planted_directory_fails_closed() {
    let p = tmp("dir");
    let (s, c) = one_entry(&p);
    std::fs::create_dir(pending(&p)).unwrap();
    assert_fails_closed(&p, &s, &c, None);
    assert!(pending(&p).is_dir());
}

#[test]
fn r2_planted_hard_link_is_never_written_through() {
    let p = tmp("hard");
    let victim = p.parent().unwrap().join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let (s, c) = one_entry(&p);
    std::fs::hard_link(&victim, pending(&p)).unwrap();
    assert_fails_closed(&p, &s, &c, Some(&victim));
}

#[test]
fn r2_planted_symlink_is_never_written_through() {
    let p = tmp("sym");
    let victim = p.parent().unwrap().join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let (s, c) = one_entry(&p);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&victim, pending(&p));
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&victim, pending(&p));
    if let Err(e) = made {
        eprintln!("skipped: this account cannot create symlinks ({e})");
        return;
    }
    assert_fails_closed(&p, &s, &c, Some(&victim));
    // A dangling symlink is refused too (create_new never creates its target).
    let gone = p.parent().unwrap().join("not-there.txt");
    std::fs::remove_file(pending(&p)).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&gone, pending(&p)).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&gone, pending(&p)).unwrap();
    c.set(Mode::FailBeforeStore);
    assert!(s.append(b"{\"n\":3}").is_err());
    assert_eq!(lines(&p), 2);
    assert!(
        !gone.exists(),
        "a file was created through a dangling symlink"
    );
}

#[cfg(windows)]
#[test]
fn r2_planted_junction_fails_closed() {
    let p = tmp("junc");
    let target = p.parent().unwrap().join("target-dir");
    std::fs::create_dir(&target).unwrap();
    let (s, c) = one_entry(&p);
    let o = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(pending(&p))
        .arg(&target)
        .output()
        .unwrap();
    assert!(o.status.success(), "mklink /J: {o:?}");
    assert_fails_closed(&p, &s, &c, None);
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
}

#[test]
fn r2_stale_regular_pending_is_replaced() {
    let p = tmp("stale");
    let (s, c) = one_entry(&p);
    std::fs::write(pending(&p), b"stale\n").unwrap();
    c.set(Mode::FailAfterStore);
    assert!(s.append(b"{\"n\":1}").is_err());
    assert_eq!(lines(&p), 1);
    let saved = std::fs::read_to_string(pending(&p)).unwrap();
    assert!(saved.contains("\"n\":1"), "{saved}");
    // The anchor holds it: the next append restores it.
    c.set(Mode::Ok);
    assert_eq!(s.append(b"{\"n\":2}").unwrap().seq, 2);
    assert_eq!(lines(&p), 3);
    assert!(!pending(&p).exists());
}

#[test]
fn r2_hard_linked_pending_is_not_read_for_restore() {
    let p = tmp("readlink");
    let (s, c) = one_entry(&p);
    c.set(Mode::FailAfterStore);
    assert!(s.append(b"{\"n\":1}").is_err());
    assert!(pending(&p).is_file());
    // A second name for the pending file: refused on the read path too.
    let alias = p.parent().unwrap().join("alias.txt");
    std::fs::hard_link(pending(&p), &alias).unwrap();
    c.set(Mode::Ok);
    assert!(s.append(b"{\"n\":2}").is_err());
    assert_eq!(lines(&p), 1);
    // Remove the extra link: the anchored entry is restored and the log continues.
    std::fs::remove_file(&alias).unwrap();
    assert_eq!(s.append(b"{\"n\":2}").unwrap().seq, 2);
    assert_eq!(lines(&p), 3);
}
