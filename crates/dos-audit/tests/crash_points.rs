//! FLAKE-01. Deterministic crash points for `kill_nine_mid_append_is_recoverable`.
//!
//! The kill -9 test kills a child appender after a sleep, so where the kill lands is
//! luck. Here the child dies (`process::exit`, no unwinding, no rollback) at an exact
//! point: after an entry is written and synced, before its anchor is published. That is
//! the "anchor one entry behind" state the kill -9 test promises to recover from. For
//! the first entry, "one behind" means "no anchor at all", which the sink refused: a
//! kill at that point left a log nobody could append to again.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use dos_audit::*;
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};

const SECRET: [u8; 32] = [7u8; 32];
const CRASH_EXIT: i32 = 86;

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

fn keys() -> Keys {
    let sk = SigningKey::from_bytes(&SECRET);
    Keys(sk.kid().to_hex(), sk.verifying_key().to_bytes())
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-audit-crash-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn anchor_of(p: &Path) -> PathBuf {
    let mut a = p.as_os_str().to_os_string();
    a.push(".anchor");
    PathBuf::from(a)
}

/// The default `FileAnchor`, except that publishing head `at` ends the process first.
struct CrashAnchor {
    inner: FileAnchor,
    at: u64,
}

impl Anchor for CrashAnchor {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        if head.seq == self.at {
            // The entry is written and synced; the process dies before the anchor moves.
            std::process::exit(CRASH_EXIT);
        }
        self.inner.publish(head)
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        self.inner.latest()
    }
}

#[test]
fn crash_child_appender() {
    // Runs only as a child of `crash_between_write_and_anchor_is_recoverable`.
    let (Ok(path), Ok(at)) = (
        std::env::var("DOS_AUDIT_CRASH_LOG"),
        std::env::var("DOS_AUDIT_CRASH_AT"),
    ) else {
        return;
    };
    let path = PathBuf::from(path);
    let anchor = CrashAnchor {
        inner: FileAnchor::new(anchor_of(&path), SigningKey::from_bytes(&SECRET)),
        at: at.parse().unwrap(),
    };
    let s = FileSink::open_with_anchor(&path, &SECRET, Some(Box::new(anchor))).unwrap();
    for i in 0.. {
        s.append(format!(r#"{{"i":{i}}}"#).as_bytes()).unwrap();
    }
}

fn crash_at(at: u64) {
    let p = tmp(&format!("at{at}"));
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["crash_child_appender", "--exact", "--test-threads=1"])
        .env("DOS_AUDIT_CRASH_LOG", &p)
        .env("DOS_AUDIT_CRASH_AT", at.to_string())
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(CRASH_EXIT),
        "child did not reach the crash point"
    );

    let k = keys();
    let opts = |a| VerifyOptions {
        keys: &k,
        now_unix_ms: 0,
        python_compat: false,
        anchor: a,
    };
    // The state the crash left: entries 0..=at on disk, the anchor at `at - 1` (none for 0).
    let v = verify_file(&p, &opts(None)).unwrap();
    assert_eq!(v.entries, at + 1);
    let anchored = read_anchor_file(&anchor_of(&p), &k, 0).unwrap();
    assert_eq!(anchored.map(|h| h.seq), at.checked_sub(1));

    // A restarted sink continues the chain, and the result verifies against its anchor.
    let s = FileSink::open(&p, &SECRET).unwrap();
    let r = s
        .append(br#"{"after":"crash"}"#)
        .unwrap_or_else(|e| panic!("crash before anchoring entry {at}: append refused: {e:?}"));
    assert_eq!(r.seq, at + 1);
    let v = verify_file_with_anchor_file(&p, &anchor_of(&p), opts(None)).unwrap();
    assert_eq!(v.head.unwrap().seq, r.seq);
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
fn crash_between_write_and_anchor_of_first_entry_is_recoverable() {
    crash_at(0);
}

#[test]
fn crash_between_write_and_anchor_of_later_entry_is_recoverable() {
    crash_at(1);
    crash_at(3);
}

/// The fix must not open a hole: a one-entry log with no anchor is continued only when
/// that entry is the sink's own (strict, signed by its key).
#[test]
fn one_unanchored_entry_from_another_key_is_still_refused() {
    let p = tmp("foreign");
    let other = FileSink::open_with_anchor(&p, &[9u8; 32], None).unwrap();
    other.append(b"{}").unwrap();
    let s = FileSink::open(&p, &SECRET).unwrap();
    assert_eq!(s.append(b"{}"), Err(StoreError::Unavailable));

    // Two unanchored entries of our own are not a crash state either.
    let p = tmp("two");
    let mine = FileSink::open_with_anchor(&p, &SECRET, None).unwrap();
    mine.append(b"{}").unwrap();
    mine.append(b"{}").unwrap();
    let s = FileSink::open(&p, &SECRET).unwrap();
    assert_eq!(s.append(b"{}"), Err(StoreError::Unavailable));
}
