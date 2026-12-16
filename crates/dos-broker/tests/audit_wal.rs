//! Write-ahead at effect release (design/audit-wal.md section 1), end to end: the broker's
//! filesystem connector runs inside `Pep::execute` with the real `dos_audit::FileSink`.
//!
//! - a full disk, a read-only log or a failing fsync during the intent append: no effect;
//! - a kill right after the intent is durable and before the effect: no effect, and the log
//!   lists the intent as open (result unknown);
//! - kill -9 at random points of a stream of writes: every file the broker created has an
//!   intent entry for its token in the verified log, and the log keeps the write-ahead rule.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
mod kernel;

use common::*;
use dos_audit::{
    FileSink, VerifyOptions, check_write_ahead, read_verified, verify_file_with_anchor_file,
};
use dos_broker::{Broker, verify_manifest};
use dos_core::sign::{SigningKey, hex_encode};
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, StoreError};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Pep, Request};
use kernel::{Kernel, NOW};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

const LOG_SECRET: [u8; 32] = [9u8; 32];

struct LogKeys(String, [u8; 32]);
impl KeyStore for LogKeys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

fn log_keys() -> LogKeys {
    let k = SigningKey::from_bytes(&LOG_SECRET);
    LogKeys(k.kid().to_hex(), k.verifying_key().to_bytes())
}

fn broker(root: &Path) -> Broker {
    let m = verify_manifest(
        &seal(&fs_manifest(root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap();
    Broker::open(m).unwrap()
}

fn sha_hex(b: &[u8]) -> String {
    hex_encode(&Sha256::digest(b))
}

fn anchor_of(log: &Path) -> PathBuf {
    let mut a = log.as_os_str().to_os_string();
    a.push(".anchor");
    PathBuf::from(a)
}

fn opts(keys: &LogKeys) -> VerifyOptions<'_> {
    VerifyOptions {
        keys,
        now_unix_ms: 0,
        python_compat: false,
        anchor: None,
    }
}

/// One `write_file` call through the PEP with `sink`, token `token`.
fn write<A: AuditSink>(
    k: &Kernel,
    b: &Broker,
    sink: &A,
    name: &str,
    token: &str,
) -> Result<AuditReceipt, Code> {
    let args = json!({"path": name, "content": "x"});
    let action = Kernel::action("write_file", &args, &format!("nonce-{token}"));
    let (decision, sig) = k.sign_for(&k.sk, "ALLOW", "write_file", &action, token);
    let pep = Pep::new(&k.keys, &k.rev, &k.spent, sink);
    let req = Request {
        decision: &decision,
        signature: &sig,
        action: &action,
        token_id: token,
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    match b.execute(&pep, &req) {
        Ok(ex) => {
            ex.result.map_err(|_| Code::EffectPanicked)?;
            Ok(ex.intent)
        }
        Err(r) => Err(r.code),
    }
}

#[test]
fn disk_full_during_intent_releases_no_effect() {
    let sb = sandbox("wal-full");
    let log = sb.dir.path().join("audit.log");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    let (k, b) = (Kernel::new(), broker(&sb.root));
    // Room for part of the intent line only.
    sink.fault().space_left.store(40, Ordering::SeqCst);
    assert_eq!(
        write(&k, &b, &sink, "a.txt", "t-full"),
        Err(Code::AuditUnavailable)
    );
    assert!(!sb.root.join("a.txt").exists(), "effect released without a durable intent");
    // The torn part was rolled back: the log is whole and verifies.
    let keys = log_keys();
    let bytes = std::fs::read(&log).unwrap();
    let v = read_verified(&bytes, &opts(&keys)).unwrap();
    // Space comes back: the same token was never spent, so the call now runs.
    sink.fault().space_left.store(-1, Ordering::SeqCst);
    let intent = write(&k, &b, &sink, "a.txt", "t-full").unwrap();
    assert!(sb.root.join("a.txt").exists());
    let bytes = std::fs::read(&log).unwrap();
    let v2 = read_verified(&bytes, &opts(&keys)).unwrap();
    assert!(v2.entries.len() > v.entries.len());
    let e = v2.by_hash(&intent.entry_hash).unwrap();
    assert_eq!(e.kind(), Some("intent"));
    let rep = check_write_ahead(&v2.entries).unwrap();
    assert_eq!(rep.executed, 1);
    assert!(rep.open_intents.is_empty());
    verify_file_with_anchor_file(&log, &anchor_of(&log), opts(&keys)).unwrap();
    sb.assert_outside_untouched();
}

#[test]
fn failing_fsync_releases_no_effect() {
    let sb = sandbox("wal-sync");
    let log = sb.dir.path().join("audit.log");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    let (k, b) = (Kernel::new(), broker(&sb.root));
    sink.fault().fail_sync.store(true, Ordering::SeqCst);
    assert_eq!(
        write(&k, &b, &sink, "s.txt", "t-sync"),
        Err(Code::AuditUnavailable)
    );
    assert!(!sb.root.join("s.txt").exists());
    let keys = log_keys();
    let bytes = std::fs::read(&log).unwrap();
    // The refusal entry could not be written either (same sink): the log is empty and whole.
    assert!(read_verified(&bytes, &opts(&keys)).unwrap().entries.is_empty());
}

#[test]
fn read_only_log_releases_no_effect() {
    let sb = sandbox("wal-ro");
    let log = sb.dir.path().join("audit.log");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    let (k, b) = (Kernel::new(), broker(&sb.root));
    write(&k, &b, &sink, "first.txt", "t-ro-0").unwrap();
    let before = std::fs::read(&log).unwrap();
    let mut p = std::fs::metadata(&log).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&log, p.clone()).unwrap();
    let r = write(&k, &b, &sink, "ro.txt", "t-ro-1");
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    std::fs::set_permissions(&log, p).unwrap();
    assert_eq!(r, Err(Code::AuditUnavailable));
    assert!(!sb.root.join("ro.txt").exists());
    assert_eq!(std::fs::read(&log).unwrap(), before);
}

/// An `AuditSink` that forwards to a `FileSink` and kills the process right after an intent
/// entry is durable (before the PEP can release the effect).
struct AbortAfterIntent(FileSink);
impl AuditSink for AbortAfterIntent {
    fn append(&self, entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        let r = self.0.append(entry)?;
        if String::from_utf8_lossy(entry).contains(r#""kind":"intent""#) {
            std::process::abort();
        }
        Ok(r)
    }
}

#[test]
fn wal_child() {
    // Runs only as a child of the kill tests below.
    let (Ok(mode), Ok(log), Ok(root)) = (
        std::env::var("DOS_WAL_MODE"),
        std::env::var("DOS_WAL_LOG"),
        std::env::var("DOS_WAL_ROOT"),
    ) else {
        return;
    };
    let round = std::env::var("DOS_WAL_ROUND").unwrap_or_default();
    let (k, b) = (Kernel::new(), broker(Path::new(&root)));
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    if mode == "abort-after-intent" {
        let s = AbortAfterIntent(sink);
        let _ = write(&k, &b, &s, "never.txt", "t-abort");
        unreachable!("the sink aborts after the intent");
    }
    for n in 0.. {
        let name = format!("r{round}-{n}.txt");
        if write(&k, &b, &sink, &name, &format!("r{round}-tok-{n}")).is_err() {
            return;
        }
    }
}

fn spawn_child(mode: &str, log: &Path, root: &Path, round: u64) -> std::process::Child {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["wal_child", "--exact", "--test-threads=1", "--nocapture"])
        .env("DOS_WAL_MODE", mode)
        .env("DOS_WAL_LOG", log)
        .env("DOS_WAL_ROOT", root)
        .env("DOS_WAL_ROUND", round.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn kill_between_intent_and_effect_releases_no_effect() {
    let sb = sandbox("wal-abort");
    let log = sb.dir.path().join("audit.log");
    let status = spawn_child("abort-after-intent", &log, &sb.root, 0)
        .wait()
        .unwrap();
    assert!(!status.success(), "child must die in the sink");
    assert!(!sb.root.join("never.txt").exists(), "effect after a kill before release");
    let keys = log_keys();
    let bytes = std::fs::read(&log).unwrap();
    let v = read_verified(&bytes, &opts(&keys)).unwrap();
    assert_eq!(v.entries.len(), 1);
    assert_eq!(v.entries[0].kind(), Some("intent"));
    let rep = check_write_ahead(&v.entries).unwrap();
    assert_eq!(rep.open_intents, vec![v.entries[0].entry_hash.clone()]);
    assert_eq!(rep.executed, 0);
    // The anchored log verifies too: the intent was fully appended and anchored.
    verify_file_with_anchor_file(&log, &anchor_of(&log), opts(&keys)).unwrap();
}

#[test]
fn kill_nine_at_random_points_never_leaves_an_effect_without_intent() {
    let sb = sandbox("wal-kill");
    let log = sb.dir.path().join("audit.log");
    let keys = log_keys();
    let mut effects_seen = 0usize;
    for round in 0..6u64 {
        let mut child = spawn_child("loop", &log, &sb.root, round);
        std::thread::sleep(Duration::from_millis(120 + round * 53));
        let _ = child.kill();
        let _ = child.wait().unwrap();
        // Recovery as an operator would run it: drop a torn last line, then verify.
        let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
        sink.repair_torn_tail().unwrap();
        drop(sink);
        let bytes = std::fs::read(&log).unwrap();
        let v = read_verified(&bytes, &opts(&keys)).unwrap();
        check_write_ahead(&v.entries).unwrap();
        let intents: std::collections::HashSet<String> = v
            .entries
            .iter()
            .filter(|e| e.kind() == Some("intent"))
            .filter_map(|e| e.str("token_digest").map(str::to_owned))
            .collect();
        for f in std::fs::read_dir(&sb.root).unwrap() {
            let name = f.unwrap().file_name().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix('r').and_then(|s| s.strip_suffix(".txt")) else {
                continue; // `projects/`
            };
            let (r, n) = rest.split_once('-').unwrap();
            let token = format!("r{r}-tok-{n}");
            assert!(
                intents.contains(&sha_hex(token.as_bytes())),
                "round {round}: {name} exists but no intent entry for {token}"
            );
            effects_seen += 1;
        }
    }
    assert!(effects_seen > 0, "the children released no effect at all");
    eprintln!("effects checked: {effects_seen}");
    sb.assert_outside_untouched();
}
