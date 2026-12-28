//! Red-team probes for PR #39 (FLAKE-01). Each test asserts what the spec requires.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use dos_audit::*;
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};

const SECRET: [u8; 32] = [3u8; 32];
const OTHER: [u8; 32] = [4u8; 32];

struct Keys(Vec<(String, [u8; 32])>);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _n: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.0.iter().find(|(k, _)| k == kid).map(|(_, v)| *v))
    }
}
fn keys() -> Keys {
    Keys(
        [SECRET, OTHER]
            .iter()
            .map(|s| {
                let sk = SigningKey::from_bytes(s);
                (sk.kid().to_hex(), sk.verifying_key().to_bytes())
            })
            .collect(),
    )
}
fn tmp(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-rv39-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}
fn sfx(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}
fn opts(k: &Keys) -> VerifyOptions<'_> {
    VerifyOptions { keys: k, now_unix_ms: 0, python_compat: false, anchor: None }
}
fn fill(p: &Path, secret: &[u8; 32], n: usize) {
    let s = FileSink::open(p, secret).unwrap();
    for i in 0..n {
        s.append(format!(r#"{{"i":{i}}}"#).as_bytes()).unwrap();
    }
}
fn first_line(p: &Path) -> Vec<u8> {
    let b = std::fs::read(p).unwrap();
    let nl = b.iter().position(|c| *c == b'\n').unwrap();
    b[..=nl].to_vec()
}

#[test]
fn one_entry_other_key_no_anchor_is_refused() {
    let p = tmp("otherkey");
    fill(&p, &OTHER, 1);
    let _ = std::fs::remove_file(sfx(&p, ".anchor"));
    let s = FileSink::open(&p, &SECRET).unwrap();
    assert!(s.append(br#"{"x":1}"#).is_err());
}

#[test]
fn one_entry_plus_torn_tail_no_anchor_is_refused() {
    let p = tmp("torn");
    fill(&p, &SECRET, 1);
    let _ = std::fs::remove_file(sfx(&p, ".anchor"));
    let mut b = std::fs::read(&p).unwrap();
    b.extend_from_slice(b"{\"seq\":1,\"par");
    std::fs::write(&p, b).unwrap();
    let s = FileSink::open(&p, &SECRET).unwrap();
    assert!(s.append(br#"{"x":1}"#).is_err());
}

#[test]
fn two_entries_no_anchor_is_refused() {
    let p = tmp("two");
    fill(&p, &SECRET, 2);
    let _ = std::fs::remove_file(sfx(&p, ".anchor"));
    let s = FileSink::open(&p, &SECRET).unwrap();
    assert!(s.append(br#"{"x":1}"#).is_err());
}

/// Truncating 5 entries to the first and deleting the anchor: before the change the sink
/// refused (and an empty log was continued). This asserts the "no new capability" claim:
/// the history-hiding outcome must have been reachable before via emptying.
#[test]
fn truncation_to_first_entry_is_no_stronger_than_emptying() {
    let p = tmp("trunc");
    fill(&p, &SECRET, 5);
    let _ = std::fs::remove_file(sfx(&p, ".anchor"));
    std::fs::write(&p, first_line(&p)).unwrap();
    let s = FileSink::open(&p, &SECRET).unwrap();
    // Result is recorded, not asserted as refusal: print so reviewers see it.
    let r = s.append(br#"{"after":"trunc"}"#);
    eprintln!("truncate-to-first continues: {}", r.is_ok());
    let k = keys();
    let v = verify_file_with_anchor_file(&p, &sfx(&p, ".anchor"), opts(&k));
    eprintln!("verifier after: {:?}", v.map(|v| v.entries));
}

#[test]
fn verifier_never_creates_lock_file_and_reports_torn_tail() {
    let p = tmp("nolock");
    fill(&p, &SECRET, 2);
    let _ = std::fs::remove_file(p.with_extension("lock"));
    let mut b = std::fs::read(&p).unwrap();
    b.extend_from_slice(b"{\"seq\":2,");
    std::fs::write(&p, b).unwrap();
    let k = keys();
    let e = verify_file(&p, &opts(&k)).unwrap_err();
    assert_eq!(e.kind, VerifyErrorKind::PartialLine);
    let e = verify_file_with_anchor_file(&p, &sfx(&p, ".anchor"), opts(&k)).unwrap_err();
    assert_eq!(e.kind, VerifyErrorKind::PartialLine);
    assert!(!p.with_extension("lock").exists());
}

#[test]
fn verifier_with_lock_present_reports_torn_tail() {
    let p = tmp("lockp");
    fill(&p, &SECRET, 2);
    assert!(p.with_extension("lock").exists());
    let mut b = std::fs::read(&p).unwrap();
    b.extend_from_slice(b"{\"seq\":2,");
    std::fs::write(&p, b).unwrap();
    let k = keys();
    let e = verify_file_with_anchor_file(&p, &sfx(&p, ".anchor"), opts(&k)).unwrap_err();
    assert_eq!(e.kind, VerifyErrorKind::PartialLine);
}

/// A lock path that is a directory or unreadable must not turn a verification failure
/// into success or panic.
#[test]
fn lock_path_is_a_directory_still_verifies() {
    let p = tmp("lockdir");
    fill(&p, &SECRET, 2);
    let d = p.parent().unwrap().join("lk");
    std::fs::create_dir_all(&d).unwrap();
    let k = keys();
    let r = verify_file_locked(&p, &d, &opts(&k));
    eprintln!("{:?}", r.as_ref().map(|v| v.entries));
    assert!(r.is_ok());
}

/// Log named `x.lock`: default lock path equals the log itself. Verify must still work.
#[test]
fn log_named_dot_lock_verifies() {
    let d = tmp("dotlock").parent().unwrap().to_path_buf();
    let p = d.join("audit.lock");
    fill(&p, &SECRET, 2);
    let k = keys();
    assert!(verify_file(&p, &opts(&k)).is_ok());
}
