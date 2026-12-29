//! E10 round 2 red team: `<log>.pending` is attacker-reachable (a file next to the log).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dos_audit::*;
use dos_core::store::{AuditSink, StoreError};

const SECRET: [u8; 32] = [7u8; 32];

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("e10-r2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

/// Anchor whose publish can be made to fail before storing.
#[derive(Clone, Default)]
struct Ctl {
    head: Arc<Mutex<Option<Head>>>,
    fail: Arc<Mutex<bool>>,
}

impl AnchorSink for Ctl {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        if *self.fail.lock().unwrap() {
            return Err(StoreError::Unavailable);
        }
        *self.head.lock().unwrap() = Some(head.clone());
        Ok(())
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        Ok(self.head.lock().unwrap().clone())
    }
}

fn lines(p: &Path) -> usize {
    std::fs::read_to_string(p).unwrap().lines().count()
}

/// Contract (design: "Err means no entry in the log"): when append returns Err the log must
/// not contain the entry. A directory planted at `<log>.pending` makes `save_pending` fail,
/// and the code then leaves the entry in the log while returning Err.
#[test]
fn planted_pending_directory_makes_a_failed_append_leave_the_entry_in_the_log() {
    let p = tmp("dir");
    let c = Ctl::default();
    let s = FileSink::open_with_anchor(&p, &SECRET, Some(Box::new(c.clone()))).unwrap();
    s.append(b"{\"n\":0}").unwrap();
    std::fs::create_dir(suffixed(&p, ".pending")).unwrap();
    *c.fail.lock().unwrap() = true;
    let r = s.append(b"{\"n\":1}");
    assert!(r.is_err());
    assert_eq!(
        lines(&p),
        1,
        "append returned Err but the signed entry is in the log"
    );
}

/// `save_pending` uses `File::create` (truncate, follows links): a hard link planted at
/// `<log>.pending` to any other writable file gets that file overwritten when a publish fails.
#[test]
fn planted_pending_hardlink_lets_a_failed_publish_overwrite_another_file() {
    let p = tmp("link");
    let victim = p.parent().unwrap().join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let c = Ctl::default();
    let s = FileSink::open_with_anchor(&p, &SECRET, Some(Box::new(c.clone()))).unwrap();
    s.append(b"{\"n\":0}").unwrap();
    std::fs::hard_link(&victim, suffixed(&p, ".pending")).unwrap();
    *c.fail.lock().unwrap() = true;
    let _ = s.append(b"{\"n\":1}");
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"precious",
        "an unrelated file was truncated and overwritten through .pending"
    );
}
