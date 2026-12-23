//! FLAKE-01. Deterministic form of `h12_verifier_during_concurrent_appends_never_false_alarms`.
//!
//! An append writes its line while holding the log's lock file. A verifier that reads the
//! log without that lock can see the line half written and reports `PartialLine` (a torn
//! write) for a healthy log. h12 hits that only when the read lands inside a write. Here the
//! test plays the writer and stops halfway through the line, holding the lock, so the read
//! lands inside the write every time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dos_audit::*;
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};

const SECRET: [u8; 32] = [0x5au8; 32];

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

fn opts(k: &Keys) -> VerifyOptions<'_> {
    VerifyOptions {
        keys: k,
        now_unix_ms: 0,
        python_compat: false,
        anchor: None,
    }
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-audit-vc-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.jsonl")
}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

/// A log with one entry, plus the exact bytes the next append writes (its line and the
/// new anchor), taken from a copy of the log so the real log is untouched.
fn log_and_next_append(p: &Path, sink: impl Fn(&Path) -> FileSink) -> (Vec<u8>, Vec<u8>) {
    sink(p).append(br#"{"n":0}"#).unwrap();
    let copy = suffixed(p, ".copy");
    std::fs::copy(p, &copy).unwrap();
    std::fs::copy(suffixed(p, ".anchor"), suffixed(&copy, ".anchor")).unwrap();
    let big = format!(r#"{{"blob":"{}"}}"#, "y".repeat(200_000));
    sink(&copy).append(big.as_bytes()).unwrap();
    let before = std::fs::read(p).unwrap();
    let after = std::fs::read(&copy).unwrap();
    let line = after[before.len()..].to_vec();
    (line, std::fs::read(suffixed(&copy, ".anchor")).unwrap())
}

/// Plays one append by hand: takes `lock` exclusively, writes the first half of `line`, runs
/// `verify` on another thread, waits up to 2 s for it, then finishes the line and the anchor
/// and unlocks. Returns what `verify` returned.
fn verify_during_half_written_line(
    p: &Path,
    lock: &Path,
    line: &[u8],
    anchor: &[u8],
    verify: impl FnOnce() -> Result<Verified, VerifyError> + Send + 'static,
) -> Result<Verified, VerifyError> {
    let l = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(lock)
        .unwrap();
    l.lock().unwrap();
    let mut f = OpenOptions::new().append(true).open(p).unwrap();
    let half = line.len() / 2;
    f.write_all(&line[..half]).unwrap();
    f.sync_all().unwrap();

    let t = std::thread::spawn(verify);
    let until = Instant::now() + Duration::from_secs(2);
    while !t.is_finished() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }

    f.write_all(&line[half..]).unwrap();
    f.sync_all().unwrap();
    std::fs::write(suffixed(p, ".anchor"), anchor).unwrap();
    l.unlock().unwrap();
    t.join().unwrap()
}

#[test]
fn verify_file_with_anchor_file_never_sees_a_half_written_line() {
    let p = tmp("default-lock");
    let (line, anchor) = log_and_next_append(&p, |q| FileSink::open(q, &SECRET).unwrap());
    let (q, a) = (p.clone(), suffixed(&p, ".anchor"));
    let r = verify_during_half_written_line(&p, &p.with_extension("lock"), &line, &anchor, {
        move || verify_file_with_anchor_file(&q, &a, opts(&keys()))
    });
    let v = r.unwrap_or_else(|e| panic!("healthy log reported broken during an append: {e}"));
    // The verifier saw either the log before the append or after it, never in between.
    assert!(v.entries == 1 || v.entries == 2, "{v:?}");
    // The hand-made append is a real one: the sink continues it.
    let s = FileSink::open(&p, &SECRET).unwrap();
    assert_eq!(s.append(b"{}").unwrap().seq, 2);
}

#[test]
fn verify_file_never_sees_a_half_written_line() {
    let p = tmp("plain");
    let (line, anchor) = log_and_next_append(&p, |q| FileSink::open(q, &SECRET).unwrap());
    let q = p.clone();
    let r = verify_during_half_written_line(&p, &p.with_extension("lock"), &line, &anchor, {
        move || verify_file(&q, &opts(&keys()))
    });
    r.unwrap_or_else(|e| panic!("healthy log reported broken during an append: {e}"));
}

/// The gateway's sink locks `<home>/locks/audit.lock`, not the default next to the log; the
/// dashboard verifies with that lock.
#[test]
fn verify_with_a_custom_lock_path_never_sees_a_half_written_line() {
    let p = tmp("custom-lock");
    let lock = p.parent().unwrap().join("locks").join("audit.lock");
    std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
    let mk = |q: &Path| {
        FileSink::open(q, &SECRET)
            .unwrap()
            .with_lock_path(q.parent().unwrap().join("locks").join("audit.lock"))
    };
    let (line, anchor) = log_and_next_append(&p, mk);
    let (q, a, lk) = (p.clone(), suffixed(&p, ".anchor"), lock.clone());
    let r = verify_during_half_written_line(&p, &lock, &line, &anchor, move || {
        verify_file_with_anchor_file_locked(&q, &a, &lk, opts(&keys()))
    });
    r.unwrap_or_else(|e| panic!("healthy log reported broken during an append: {e}"));
}

/// A torn tail left by a crash is still reported: the lock only removes the false alarm.
#[test]
fn a_torn_tail_with_no_writer_is_still_partial_line() {
    let p = tmp("torn");
    let (line, _) = log_and_next_append(&p, |q| FileSink::open(q, &SECRET).unwrap());
    let mut f = OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(&line[..line.len() / 2]).unwrap();
    drop(f);
    let k = keys();
    for r in [
        verify_file(&p, &opts(&k)),
        verify_file_with_anchor_file(&p, &suffixed(&p, ".anchor"), opts(&k)),
    ] {
        assert_eq!(r.unwrap_err().kind, VerifyErrorKind::PartialLine);
    }
}
