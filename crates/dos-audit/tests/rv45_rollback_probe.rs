//! Reviewer probe for PR #45 (A-ROLLBACK). Windows only: a helper process that memory-maps
//! the log makes the sink's `set_len` rollback fail with ERROR_USER_MAPPED_FILE, so the
//! rollback fails for real, without the crate's cfg(test) seam (and without unsafe code,
//! which the workspace forbids). The helper is `python` (override with RV_PY).
//!
//! RV45-1: the poison is a flag on one `FileSink` value. The PR's own doc says to "check the
//! log and reopen the sink", but a reopened sink (or another process) sees a valid log that
//! holds the entry whose append reported Err, and appends the retry as a second entry.
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use dos_audit::*;
use dos_core::store::{AuditSink, StoreError};

fn py() -> String {
    std::env::var("RV_PY").unwrap_or_else(|_| "python".to_owned())
}

/// Publishing starts a helper process that memory-maps the log, then fails the publish.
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

fn lines(p: &std::path::Path) -> usize {
    std::fs::read(p)
        .unwrap()
        .iter()
        .filter(|b| **b == b'\n')
        .count()
}

#[test]
fn reopened_sink_after_a_poisoned_one_must_not_write_a_duplicate() {
    let dir = std::env::temp_dir().join(format!("rv45-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.log");
    let secret = [9u8; 32];
    let entry = br#"{"kind":"outcome","ran":true,"tok":"t1"}"#;

    let anchor = MapThenFail {
        log: path.clone(),
        held: Mutex::new(vec![]),
    };
    let sink = FileSink::open_with_anchor(&path, &secret, Some(Box::new(anchor))).unwrap();
    let first = sink.append(entry);
    assert_eq!(first, Err(StoreError::Unavailable));
    // The rollback really failed (the harness works): the entry is still there and the sink
    // is poisoned. If this fails the probe is invalid, not the code.
    assert_eq!(lines(&path), 1, "probe invalid: rollback did not fail");
    assert!(sink.is_poisoned(), "probe invalid: sink not poisoned");
    drop(sink); // kills the mapping helper

    // The documented recovery: reopen. The caller saw Err, so it retries.
    let reopened = FileSink::open(&path, &secret).unwrap();
    let retry = reopened.append(entry);
    let n = lines(&path);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        retry.is_err() || n == 1,
        "RV45-1: reopened sink accepted the retry; log now holds {n} entries for one call"
    );
}
