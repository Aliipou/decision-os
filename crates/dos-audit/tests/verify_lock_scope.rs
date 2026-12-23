//! FLAKE-01. The verifier takes the writers' lock (shared) only while it reads the bytes.
//!
//! It checks signatures and hashes after releasing the lock. If it held the lock while
//! checking, every append would wait for the whole check of a large log. The first FLAKE-01
//! fix did hold it, and h12 slowed from 15 s to 130 s on CI.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use dos_audit::*;
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};

const SECRET: [u8; 32] = [0x5au8; 32];

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-audit-vls-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.jsonl")
}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

/// Trusts the sink's key. Every lookup (the verifier makes one per signature it checks)
/// first tries to take the writers' lock exclusively without waiting, as an append would.
struct LockProbe {
    kid: String,
    key: [u8; 32],
    lock: PathBuf,
    lookups: AtomicUsize,
    blocked: AtomicUsize,
}

impl KeyStore for LockProbe {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let f = File::options().write(true).open(&self.lock).unwrap();
        match f.try_lock() {
            Ok(()) => f.unlock().unwrap(),
            Err(_) => {
                self.blocked.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok((kid == self.kid).then_some(self.key))
    }
}

fn probe(lock: PathBuf) -> LockProbe {
    let sk = SigningKey::from_bytes(&SECRET);
    LockProbe {
        kid: sk.kid().to_hex(),
        key: sk.verifying_key().to_bytes(),
        lock,
        lookups: AtomicUsize::new(0),
        blocked: AtomicUsize::new(0),
    }
}

fn opts(k: &LockProbe) -> VerifyOptions<'_> {
    VerifyOptions {
        keys: k,
        now_unix_ms: 0,
        python_compat: false,
        anchor: None,
    }
}

fn check(k: &LockProbe) {
    assert!(
        k.lookups.load(Ordering::SeqCst) > 0,
        "the probe was never asked"
    );
    assert_eq!(
        k.blocked.load(Ordering::SeqCst),
        0,
        "a writer could not take the lock while the verifier checked signatures"
    );
}

#[test]
fn verifier_holds_the_default_lock_only_while_reading() {
    let p = tmp("default");
    let s = FileSink::open(&p, &SECRET).unwrap();
    for i in 0..3 {
        s.append(format!(r#"{{"n":{i}}}"#).as_bytes()).unwrap();
    }
    let k = probe(p.with_extension("lock"));
    verify_file(&p, &opts(&k)).unwrap();
    verify_file_with_anchor_file(&p, &suffixed(&p, ".anchor"), opts(&k)).unwrap();
    check(&k);
}

#[test]
fn verifier_holds_a_custom_lock_only_while_reading() {
    let p = tmp("custom");
    let lock = p.parent().unwrap().join("audit-custom.lock");
    let s = FileSink::open(&p, &SECRET).unwrap().with_lock_path(&lock);
    for i in 0..3 {
        s.append(format!(r#"{{"n":{i}}}"#).as_bytes()).unwrap();
    }
    let k = probe(lock.clone());
    verify_file_locked(&p, &lock, &opts(&k)).unwrap();
    verify_file_with_anchor_file_locked(&p, &suffixed(&p, ".anchor"), &lock, opts(&k)).unwrap();
    check(&k);
}
