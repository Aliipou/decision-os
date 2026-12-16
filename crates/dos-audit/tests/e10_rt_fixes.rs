//! E10 red-team fixes (design/e10-audit.md, failure modes):
//! - E10-RT1: `dos-audit verify` without any anchor is a failure unless `--no-anchor`.
//! - E10-RT2: a publish whose outcome is unknown never locks the log out and never weakens
//!   truncation detection.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use dos_audit::*;
use dos_core::sign::{SigningKey, hex_encode};
use dos_core::store::{AuditSink, KeyStore, StoreError};

const SECRET: [u8; 32] = [7u8; 32];

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("e10-rtfix-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

fn pubhex() -> String {
    hex_encode(&SigningKey::from_bytes(&SECRET).verifying_key().to_bytes())
}

struct Keys;
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        let vk = SigningKey::from_bytes(&SECRET).verifying_key();
        Ok((kid == vk.kid().to_hex()).then_some(vk.to_bytes()))
    }
}

fn verify_with(p: &Path, anchor: Option<Head>) -> Result<Verified, VerifyError> {
    verify_file(
        p,
        &VerifyOptions {
            keys: &Keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor,
        },
    )
}

fn lines(p: &Path) -> usize {
    std::fs::read_to_string(p).unwrap().lines().count()
}

fn keep_lines(p: &Path, n: usize) {
    let t = std::fs::read_to_string(p).unwrap();
    let keep: String = t.split_inclusive('\n').take(n).collect();
    std::fs::write(p, keep).unwrap();
}

fn cli(args: &[&str]) -> std::process::Output {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_dos-audit"));
    for k in [
        "DOS_AUDIT_MODE",
        "DOS_AUDIT_ANCHOR_URL",
        "DOS_AUDIT_LOG_ID",
        "DOS_AUDIT_ANCHOR_TOKEN",
        "DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP",
    ] {
        c.env_remove(k);
    }
    c.args(args).output().unwrap()
}

// ---------------------------------------------------------------- E10-RT1

#[test]
fn rt1_verify_refuses_a_missing_anchor_and_says_how_to_opt_out() {
    let p = tmp("rt1a");
    let s = FileSink::open_configured(&p, &SECRET, &AnchorConfig::default()).unwrap();
    for i in 0..3 {
        s.append(format!("{{\"n\":{i}}}").as_bytes()).unwrap();
    }
    drop(s);
    // Intact log with its anchor: ok.
    let o = cli(&["verify", p.to_str().unwrap(), "--key", &pubhex()]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    // Anchor deleted, log intact: still a failure (indistinguishable from truncation).
    std::fs::remove_file(suffixed(&p, ".anchor")).unwrap();
    let o = cli(&["verify", p.to_str().unwrap(), "--key", &pubhex()]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("no anchor") && err.contains("--no-anchor"),
        "{err}"
    );
    assert!(
        o.stdout.is_empty(),
        "nothing on stdout for a failure: {o:?}"
    );
    // Explicit opt-out: chain and signatures only.
    let o = cli(&[
        "verify",
        p.to_str().unwrap(),
        "--key",
        &pubhex(),
        "--no-anchor",
    ]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("not checked"));
    // `--no-anchor` still rejects a broken chain.
    let mut b = std::fs::read(&p).unwrap();
    let i = b.iter().position(|c| *c == b'1').unwrap();
    b[i] = b'9';
    std::fs::write(&p, b).unwrap();
    let o = cli(&[
        "verify",
        p.to_str().unwrap(),
        "--key",
        &pubhex(),
        "--no-anchor",
    ]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
}

#[test]
fn rt1_empty_log_without_anchor_is_refused_too() {
    let p = tmp("rt1b");
    std::fs::write(&p, b"").unwrap();
    let o = cli(&["verify", p.to_str().unwrap(), "--key", &pubhex()]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
}

// ---------------------------------------------------------------- E10-RT2

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ok,
    /// The publish fails before the remote stores the head.
    FailBeforeStore,
    /// The remote stores the head, then the reply is lost.
    FailAfterStore,
}

/// An in-memory anchor whose next publish can be made to fail, with every publish recorded.
#[derive(Clone)]
struct Ctl {
    head: Arc<Mutex<Option<Head>>>,
    mode: Arc<Mutex<Mode>>,
    published: Arc<Mutex<Vec<Head>>>,
}

impl Ctl {
    fn new() -> Ctl {
        Ctl {
            head: Arc::default(),
            mode: Arc::new(Mutex::new(Mode::Ok)),
            published: Arc::default(),
        }
    }
    fn set(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }
    fn head(&self) -> Option<Head> {
        self.head.lock().unwrap().clone()
    }
}

impl AnchorSink for Ctl {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        let mut m = self.mode.lock().unwrap();
        let mode = *m;
        *m = Mode::Ok; // one failure at a time
        match mode {
            Mode::FailBeforeStore => Err(StoreError::Unavailable),
            Mode::FailAfterStore => {
                *self.head.lock().unwrap() = Some(head.clone());
                Err(StoreError::Unavailable)
            }
            Mode::Ok => {
                *self.head.lock().unwrap() = Some(head.clone());
                self.published.lock().unwrap().push(head.clone());
                Ok(())
            }
        }
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        Ok(self.head())
    }
}

fn sink(p: &Path, c: &Ctl) -> FileSink {
    FileSink::open_with_anchor(p, &SECRET, Some(Box::new(c.clone()))).unwrap()
}

#[test]
fn rt2_publish_ok_keeps_anchor_and_log_equal() {
    let p = tmp("ok");
    let c = Ctl::new();
    let s = sink(&p, &c);
    for i in 0..3 {
        let r = s.append(format!("{{\"n\":{i}}}").as_bytes()).unwrap();
        assert_eq!(c.head().unwrap().seq, r.seq);
        assert_eq!(c.head().unwrap().entry_hash, r.entry_hash);
    }
    assert_eq!(verify_with(&p, c.head()).unwrap().entries, 3);
    assert!(!suffixed(&p, ".pending").exists());
}

#[test]
fn rt2_publish_error_before_store_leaves_no_entry_and_the_log_continues() {
    let p = tmp("before");
    let c = Ctl::new();
    let s = sink(&p, &c);
    s.append(b"{\"n\":0}").unwrap();
    c.set(Mode::FailBeforeStore);
    assert_eq!(s.append(b"{\"n\":1}"), Err(StoreError::Unavailable));
    // Err means no entry: the log stays at h, the anchor at h, the entry is only pending.
    assert_eq!(lines(&p), 1);
    assert_eq!(c.head().unwrap().seq, 0);
    assert!(suffixed(&p, ".pending").exists());
    // The next append continues at h+1 with its own content; the stale pending entry is
    // never restored (the anchor does not hold it) and is removed.
    let r = s.append(b"{\"n\":2}").unwrap();
    assert_eq!(r.seq, 1);
    assert_eq!(c.head().unwrap().entry_hash, r.entry_hash);
    assert!(!suffixed(&p, ".pending").exists());
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains("\"n\":2") && !text.contains("\"n\":1"));
    assert_eq!(verify_with(&p, c.head()).unwrap().entries, 2);
}

#[test]
fn rt2_log_ahead_of_anchor_is_republished_on_the_next_append() {
    // Anchor at h, log at h+1 (an entry kept after a publish of unknown outcome, or a
    // writer that could not save the pending copy).
    let p = tmp("ahead");
    let c = Ctl::new();
    let s = sink(&p, &c);
    s.append(b"{\"n\":0}").unwrap();
    drop(s);
    let plain = FileSink::open_with_anchor(&p, &SECRET, None).unwrap();
    let r1 = plain.append(b"{\"n\":1}").unwrap();
    drop(plain);
    assert_eq!(c.head().unwrap().seq, 0);
    let s = sink(&p, &c);
    let r2 = s.append(b"{\"n\":2}").unwrap();
    let pubs = c.published.lock().unwrap().clone();
    let seqs: Vec<u64> = pubs.iter().map(|h| h.seq).collect();
    assert_eq!(seqs, vec![0, 1, 2], "h+1 re-published before h+2");
    assert_eq!(pubs[1].entry_hash, r1.entry_hash);
    assert_eq!(c.head().unwrap().entry_hash, r2.entry_hash);
    assert_eq!(verify_with(&p, c.head()).unwrap().entries, 3);
}

#[test]
fn rt2_log_ahead_of_anchor_with_a_forged_entry_is_refused() {
    let p = tmp("aheadforged");
    let c = Ctl::new();
    let s = sink(&p, &c);
    s.append(b"{\"n\":0}").unwrap();
    drop(s);
    // An entry chained correctly but signed by another key.
    let other = FileSink::open_with_anchor(&p, &[9u8; 32], None).unwrap();
    other.append(b"{\"n\":1}").unwrap();
    drop(other);
    let s = sink(&p, &c);
    assert!(s.append(b"{\"n\":2}").is_err());
    assert_eq!(c.published.lock().unwrap().len(), 1, "nothing re-published");
}

#[test]
fn rt2_publish_error_after_store_restores_the_entry_and_continues() {
    let p = tmp("after");
    let c = Ctl::new();
    let s = sink(&p, &c);
    s.append(b"{\"n\":0}").unwrap();
    c.set(Mode::FailAfterStore);
    assert_eq!(s.append(b"{\"n\":1}"), Err(StoreError::Unavailable));
    // The anchor holds h+1; the log was rolled back to h, the entry kept pending.
    assert_eq!(c.head().unwrap().seq, 1);
    assert_eq!(lines(&p), 1);
    // A verifier sees exactly that: the log lacks the anchored entry.
    assert_eq!(
        verify_with(&p, c.head()).unwrap_err().kind,
        VerifyErrorKind::Truncated
    );
    // The next append (a fresh process too) restores the anchored entry and continues.
    drop(s);
    let s = sink(&p, &c);
    let r = s.append(b"{\"n\":2}").unwrap();
    assert_eq!(r.seq, 2);
    assert_eq!(lines(&p), 3);
    assert!(std::fs::read_to_string(&p).unwrap().contains("\"n\":1"));
    assert!(!suffixed(&p, ".pending").exists());
    assert_eq!(verify_with(&p, c.head()).unwrap().entries, 3);
}

#[test]
fn rt2_anchor_ahead_of_log_is_still_refused_as_truncation() {
    let p = tmp("trunc");
    let c = Ctl::new();
    let s = sink(&p, &c);
    for i in 0..3 {
        s.append(format!("{{\"n\":{i}}}").as_bytes()).unwrap();
    }
    drop(s);
    let full = std::fs::read_to_string(&p).unwrap();
    let last: String = full.split_inclusive('\n').nth(2).unwrap().to_string();
    let second: String = full.split_inclusive('\n').nth(1).unwrap().to_string();
    // Truncated by one, no pending entry: refused.
    keep_lines(&p, 2);
    let s = sink(&p, &c);
    assert!(s.append(b"{}").is_err());
    assert_eq!(lines(&p), 2);
    // A pending file that is not the anchored entry (another entry of the log): refused.
    std::fs::write(suffixed(&p, ".pending"), &second).unwrap();
    assert!(s.append(b"{}").is_err());
    // A pending file with garbage or two lines: refused.
    std::fs::write(suffixed(&p, ".pending"), format!("{last}{last}")).unwrap();
    assert!(s.append(b"{}").is_err());
    std::fs::write(suffixed(&p, ".pending"), b"{}\n").unwrap();
    assert!(s.append(b"{}").is_err());
    // Truncated by two, the last entry offered as pending: refused (it does not chain).
    keep_lines(&p, 1);
    std::fs::write(suffixed(&p, ".pending"), &last).unwrap();
    assert!(s.append(b"{}").is_err());
    assert_eq!(lines(&p), 1);
    // Wiped log: refused.
    std::fs::write(&p, b"").unwrap();
    let _ = std::fs::remove_file(suffixed(&p, ".pending"));
    assert!(s.append(b"{}").is_err());
    assert_eq!(lines(&p), 0);
    // The verifier agrees.
    assert!(verify_with(&p, c.head()).is_err());
}

#[test]
fn rt2_pending_entry_of_the_anchored_head_signed_by_another_key_is_refused() {
    // Another key holder cannot produce an entry with the anchored entry_hash, but check
    // the signature path anyway: an anchor that names a foreign entry is refused.
    let p = tmp("foreign");
    let q = tmp("foreign-src");
    let c = Ctl::new();
    let s = sink(&p, &c);
    s.append(b"{\"n\":0}").unwrap();
    // Build the same seq-1 entry chained to our head but signed by another key.
    std::fs::copy(&p, &q).unwrap();
    let other = FileSink::open_with_anchor(&q, &[9u8; 32], None).unwrap();
    let r = other.append(b"{\"n\":1}").unwrap();
    let foreign: String = std::fs::read_to_string(&q)
        .unwrap()
        .split_inclusive('\n')
        .nth(1)
        .unwrap()
        .to_string();
    std::fs::write(suffixed(&p, ".pending"), foreign).unwrap();
    *c.head.lock().unwrap() = Some(Head {
        seq: 1,
        entry_hash: r.entry_hash,
    });
    assert!(s.append(b"{}").is_err());
    assert_eq!(lines(&p), 1);
}
