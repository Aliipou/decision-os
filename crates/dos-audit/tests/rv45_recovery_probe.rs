//! Reviewer probe 2 for PR #45 at 9d82cff (durable poison marker). Windows only, same
//! harness as rv45_rollback_probe.rs (a python helper maps the log so the rollback fails).
//!
//! RV45-2: the documented recovery is "delete the marker; appends resume after it is gone"
//! (`FileSink::is_poisoned` doc). But the sink that saw the failure keeps its in-memory
//! `poisoned` flag forever, so in the long-running process (the one that must be recovered)
//! appends keep refusing after the owner has cleared the marker, until that process restarts.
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
use std::sync::atomic::{AtomicBool, Ordering};

use dos_audit::*;
use dos_core::store::{AuditSink, StoreError};

fn py() -> String {
    std::env::var("RV_PY").unwrap_or_else(|_| "python".to_owned())
}

/// The first publish maps the log (so the rollback cannot shrink it) and fails; later
/// publishes succeed.
struct MapOnceThenFail {
    log: PathBuf,
    done: AtomicBool,
    held: Mutex<Vec<Child>>,
}

impl Anchor for MapOnceThenFail {
    fn publish(&self, _head: &Head) -> Result<(), StoreError> {
        if self.done.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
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

impl Drop for MapOnceThenFail {
    fn drop(&mut self) {
        for mut c in self.held.lock().unwrap().drain(..) {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn same_sink_resumes_after_the_owner_deletes_the_marker() {
    let dir = std::env::temp_dir().join(format!("rv45b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.log");
    let secret = [9u8; 32];
    let entry = br#"{"kind":"outcome","ran":true,"tok":"t1"}"#;
    let next = br#"{"kind":"outcome","ran":true,"tok":"t2"}"#;

    let anchor = MapOnceThenFail {
        log: path.clone(),
        done: AtomicBool::new(false),
        held: Mutex::new(vec![]),
    };
    let sink = FileSink::open_with_anchor(&path, &secret, Some(Box::new(anchor))).unwrap();
    assert_eq!(sink.append(entry), Err(StoreError::Unavailable));
    assert!(sink.is_poisoned(), "probe invalid: not poisoned");
    let marker = sink.poison_path();
    assert!(marker.exists(), "probe invalid: no marker written");

    // Owner recovery, exactly as documented: inspect the log, delete the marker.
    std::fs::remove_file(&marker).unwrap();
    assert!(
        !sink.is_poisoned(),
        "RV45-2: is_poisoned still true after the marker is gone (sticky in-memory flag)"
    );
    let r = sink.append(next);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        r.is_ok(),
        "RV45-2: documented recovery does not resume appends on the running sink: {r:?}"
    );
}
