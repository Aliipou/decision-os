//! Red team E10 (audit): failing tests for proven findings.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use dos_audit::*;
use dos_core::sign::{SigningKey, hex_encode};
use dos_core::store::{AuditSink, StoreError};

const SECRET: [u8; 32] = [7u8; 32];

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rt-e10-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

/// E10-RT1: truncate the tail AND delete `<log>.anchor`: `verify` with the right key exits 0
/// (only a stderr warning), so the deletion attack the anchor exists to stop succeeds.
#[test]
fn e10_rt1_truncate_and_delete_anchor_is_accepted_by_cli() {
    let p = tmp("rt1");
    let sink = FileSink::open_configured(&p, &SECRET, &AnchorConfig::default()).unwrap();
    for i in 0..3 {
        sink.append(format!("{{\"n\":{i}}}").as_bytes()).unwrap();
    }
    drop(sink);
    let text = std::fs::read_to_string(&p).unwrap();
    let first: String = text.split_inclusive('\n').take(1).collect();
    std::fs::write(&p, first).unwrap();
    let mut a = p.clone().into_os_string();
    a.push(".anchor");
    std::fs::remove_file(PathBuf::from(a)).unwrap();
    let pk = hex_encode(&SigningKey::from_bytes(&SECRET).verifying_key().to_bytes());
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_dos-audit"))
        .args(["verify", p.to_str().unwrap(), "--key", &pk])
        .output()
        .unwrap();
    assert_ne!(
        o.status.code(),
        Some(0),
        "truncated log with its anchor deleted verified OK: {}",
        String::from_utf8_lossy(&o.stdout)
    );
}

/// An anchor whose first publish is applied but reports failure (a PUT that was stored and
/// whose response timed out).
struct AppliedButErr {
    head: Arc<Mutex<Option<Head>>>,
    failed_once: Mutex<bool>,
}

impl AnchorSink for AppliedButErr {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        *self.head.lock().unwrap() = Some(head.clone());
        let mut f = self.failed_once.lock().unwrap();
        if !*f {
            *f = true;
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        Ok(self.head.lock().unwrap().clone())
    }
}

/// E10-RT2: one ambiguous publish error (stored remotely, response lost) makes the sink roll
/// the entry back while the anchor keeps the head: every later append is refused forever.
#[test]
fn e10_rt2_ambiguous_publish_failure_locks_the_log_out() {
    let p = tmp("rt2");
    let a = AppliedButErr {
        head: Arc::default(),
        failed_once: Mutex::new(true), // let entry 0 publish normally
    };
    let sink = FileSink::open_with_anchor(&p, &SECRET, Some(Box::new(a))).unwrap();
    sink.append(b"{\"n\":0}").unwrap();
    drop(sink);
    // fresh sink, same anchor semantics: entry 1's publish is applied but errs
    let a = AppliedButErr {
        head: Arc::default(),
        failed_once: Mutex::new(false),
    };
    let p2 = tmp("rt2b");
    let sink = FileSink::open_with_anchor(&p2, &SECRET, Some(Box::new(a))).unwrap();
    assert!(sink.append(b"{\"n\":0}").is_err()); // ambiguous failure, rolled back
    assert!(
        sink.append(b"{\"n\":1}").is_ok(),
        "after one transient publish error the log refuses every append (anchor ahead of log)"
    );
}
