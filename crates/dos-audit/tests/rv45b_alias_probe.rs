//! Reviewer probe for PR #45 at 495a2c5 (process-wide poison registry + marker before
//! rollback). Windows only, same harness as rv45_rollback_probe.rs (a python helper maps the
//! log so the rollback fails for real).
//!
//! RV45-3: the poison is keyed by path text, not by file identity. The registry key is
//! `canonicalize(path)` (a hard link has another canonical path) and the marker is
//! `<path>.poisoned`. A second name for the same log file (hard link) therefore sees
//! neither the registry entry nor the marker, and appends the retry as a second entry.
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use dos_audit::*;
use dos_core::store::{AuditSink, StoreError};

fn py() -> String {
    std::env::var("RV_PY").unwrap_or_else(|_| "python".to_owned())
}

struct MapThenFail {
    log: PathBuf,
    held: Mutex<Vec<Child>>,
}

impl Anchor for MapThenFail {
    fn publish(&self, _head: &Head) -> Result<(), StoreError> {
        let code = "import mmap,sys\nf=open(sys.argv[1],'rb')\nm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)\nprint('ready',flush=True)\nsys.stdin.read()\n";
        let mut c = Command::new(py())
            .args(["-c", code])
            .arg(&self.log)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("python helper (set RV_PY)");
        let mut line = String::new();
        BufReader::new(c.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "ready");
        self.held.lock().unwrap().push(c);
        Err(StoreError::Unavailable)
    }
}

impl Drop for MapThenFail {
    fn drop(&mut self) {
        for mut c in self.held.lock().unwrap().drain(..) {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn lines(p: &Path) -> usize {
    std::fs::read(p)
        .unwrap()
        .iter()
        .filter(|b| **b == b'\n')
        .count()
}

#[test]
fn a_hard_link_to_a_poisoned_log_must_not_accept_the_retry() {
    let dir = std::env::temp_dir().join(format!("rv45c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.log");
    let alias = dir.join("audit-alias.log");
    let secret = [9u8; 32];
    let entry = br#"{"kind":"outcome","ran":true,"tok":"t1"}"#;

    let anchor = MapThenFail {
        log: path.clone(),
        held: Mutex::new(vec![]),
    };
    let sink = FileSink::open_with_anchor(&path, &secret, Some(Box::new(anchor))).unwrap();
    assert_eq!(sink.append(entry), Err(StoreError::Unavailable));
    assert!(sink.is_poisoned(), "probe invalid: not poisoned");
    assert_eq!(lines(&path), 1, "probe invalid: rollback did not fail");

    // The same file under a second name.
    std::fs::hard_link(&path, &alias).unwrap();
    let second = FileSink::open(&alias, &secret).unwrap();
    let retry = second.append(entry);
    let n = lines(&path);
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        retry.is_err() && n == 1,
        "RV45-3: a hard link to the poisoned log accepted the retry ({retry:?}); the log holds {n} entries for one call"
    );
}
