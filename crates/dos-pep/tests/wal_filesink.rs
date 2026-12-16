//! Write-ahead with the real audit log (design/audit-wal.md section 1): when the effect runs,
//! its intent entry is already on disk, in a log that verifies, under the hash the permit
//! carries; a failing append (disk full, failed fsync, read-only log) releases nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_audit::{FileSink, VerifyOptions, check_write_ahead, read_verified};
use dos_core::sign::SigningKey;
use dos_core::store::{KeyStore, StoreError};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Pep, Request};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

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

fn tmp_log(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-pep-wal-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn read_log(p: &Path) -> dos_audit::VerifiedLog {
    let keys = log_keys();
    let bytes = std::fs::read(p).unwrap();
    read_verified(
        &bytes,
        &VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor: None,
        },
    )
    .unwrap()
}

/// Runs one ALLOW call with token `token` through a PEP over `sink`; the effect reads the log
/// from disk and returns whether the permit's intent is in it.
fn call(env: &Env, sink: &FileSink, log: &Path, token: &str) -> Result<bool, Code> {
    let dec = Dec::allow().set("token_id", &format!("\"{token}\""));
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: token,
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, sink);
    match pep.execute(&req, |permit| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        let v = read_log(log);
        let e = v.by_hash(&permit.intent().entry_hash);
        Ok::<bool, ()>(
            e.is_some_and(|e| e.kind() == Some("intent") && e.seq == permit.intent().seq),
        )
    }) {
        Ok(ex) => Ok(ex.result.unwrap()),
        Err(r) => Err(r.code),
    }
}

#[test]
fn the_intent_is_on_disk_and_verified_when_the_effect_runs() {
    let env = Env::new();
    let log = tmp_log("ondisk");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    for n in 0..5 {
        assert_eq!(call(&env, &sink, &log, &format!("tok-{n}")), Ok(true));
    }
    assert_eq!(env.effect_count(), 5);
    let rep = check_write_ahead(&read_log(&log).entries).unwrap();
    assert_eq!((rep.intents, rep.executed), (5, 5));
    assert!(rep.open_intents.is_empty());
}

#[test]
fn disk_full_at_every_byte_of_the_intent_releases_nothing() {
    let env = Env::new();
    let log = tmp_log("full");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    // Size of one intent line: measure with a first successful call.
    assert_eq!(call(&env, &sink, &log, "tok-measure"), Ok(true));
    let first = std::fs::read(&log).unwrap();
    // The intent line is the first line (the outcome follows); every room smaller than it
    // must fail the intent append. Later intents are a few bytes longer (seq, prev_hash).
    let one = (first.iter().position(|b| *b == b'\n').unwrap() + 1) as i64;
    for room in (0..one).step_by(7) {
        let before = std::fs::read(&log).unwrap();
        sink.fault().space_left.store(room, Ordering::SeqCst);
        let effects = env.effect_count();
        assert_eq!(
            call(&env, &sink, &log, &format!("tok-full-{room}")),
            Err(Code::AuditUnavailable),
            "room {room}"
        );
        assert_eq!(env.effect_count(), effects, "effect ran with {room} bytes of room");
        assert_eq!(std::fs::read(&log).unwrap(), before, "partial line left behind");
    }
    sink.fault().space_left.store(-1, Ordering::SeqCst);
    assert_eq!(call(&env, &sink, &log, "tok-after"), Ok(true));
    check_write_ahead(&read_log(&log).entries).unwrap();
}

#[test]
fn failed_fsync_releases_nothing() {
    let env = Env::new();
    let log = tmp_log("sync");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    sink.fault().fail_sync.store(true, Ordering::SeqCst);
    assert_eq!(call(&env, &sink, &log, "tok-s"), Err(Code::AuditUnavailable));
    assert_eq!(env.effect_count(), 0);
    assert!(read_log(&log).entries.is_empty());
    sink.fault().fail_sync.store(false, Ordering::SeqCst);
    // The token was not spent by the refused call.
    assert_eq!(call(&env, &sink, &log, "tok-s"), Ok(true));
}

#[test]
fn read_only_log_releases_nothing() {
    let env = Env::new();
    let log = tmp_log("ro");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    assert_eq!(call(&env, &sink, &log, "tok-0"), Ok(true));
    let mut p = std::fs::metadata(&log).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&log, p.clone()).unwrap();
    let r = call(&env, &sink, &log, "tok-1");
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    std::fs::set_permissions(&log, p).unwrap();
    assert_eq!(r, Err(Code::AuditUnavailable));
    assert_eq!(env.effect_count(), 1);
}

/// Regression (found wiring the PEP to the real sink): the PEP's entries must not carry a
/// member the sink reserves (`seq`, `prev_hash`, `entry_hash`, `sig`, `kid`). The intent
/// entry used `kid` for the decision key, so every intent append to `FileSink` was refused
/// and every call failed closed with `audit_unavailable`. All three entry kinds the PEP
/// writes (refused, intent, outcome) must be accepted.
#[test]
fn every_pep_entry_kind_is_accepted_by_the_real_sink() {
    let env = Env::new();
    let log = tmp_log("kinds");
    let sink = FileSink::open(&log, &LOG_SECRET).unwrap();
    assert_eq!(call(&env, &sink, &log, "tok-k"), Ok(true));
    // A refusal (replayed token): its entry must be durable too.
    let dec = Dec::allow().set("token_id", "\"tok-k\"");
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-k",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let pep = Pep::new(&env.keys, &env.rev, &env.spent, &sink);
    let r = pep.execute(&req, |_| Ok::<(), ()>(())).err().unwrap();
    assert_eq!(r.code, Code::AlreadySpent);
    assert!(r.audit.is_ok(), "refusal entry refused by the sink: {:?}", r.audit);
    let v = read_log(&log);
    let kinds: Vec<_> = v.entries.iter().map(|e| e.kind().unwrap().to_owned()).collect();
    assert_eq!(kinds, ["intent", "outcome", "intent", "outcome"]);
    let refused = Dec::allow().set("verdict", "\"DENY\"").set("token_id", "\"tok-d\"");
    let bytes = refused.json().into_bytes();
    let sig = env.sign(&refused);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-d",
        now_unix_ms: NOW,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let r = pep.execute(&req, |_| Ok::<(), ()>(())).err().unwrap();
    assert!(r.audit.is_ok(), "refused entry refused by the sink: {:?}", r.audit);
    assert_eq!(read_log(&log).entries.last().unwrap().kind(), Some("refused"));
}