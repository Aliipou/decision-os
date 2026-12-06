//! E10 (E-A1, E-A2): pluggable anchor sinks, production mode, file identity.
//! Design: `design/e10-audit.md`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use dos_audit::*;
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};
use support::AnchorServer;

const SECRET: [u8; 32] = [0x5au8; 32];

struct Keys(Vec<(String, [u8; 32])>);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.0.iter().find(|(k, _)| k == kid).map(|(_, v)| *v))
    }
}

fn keys() -> Keys {
    let sk = SigningKey::from_bytes(&SECRET);
    Keys(vec![(sk.kid().to_hex(), sk.verifying_key().to_bytes())])
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-audit-e10-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.jsonl")
}

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let v: Vec<(String, String)> = pairs
        .iter()
        .map(|(a, b)| ((*a).into(), (*b).into()))
        .collect();
    move |k: &str| v.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone())
}

fn remote_cfg(url: &str) -> AnchorConfig {
    AnchorConfig::from_vars(vars(&[("DOS_AUDIT_ANCHOR_URL", url)])).unwrap()
}

fn verify_remote(p: &Path, url: &str) -> Result<Verified, VerifyError> {
    let k = keys();
    let cfg = remote_cfg(url);
    let head = read_external_head(&cfg, &k, 0)?;
    let opts = VerifyOptions {
        keys: &k,
        now_unix_ms: 0,
        python_compat: false,
        anchor: head.clone(),
    };
    let v = verify_file(p, &opts)?;
    if head.is_none() && v.entries > 0 {
        return Err(VerifyError {
            line: None,
            kind: VerifyErrorKind::AnchorMissing,
        });
    }
    Ok(v)
}

// ---------------------------------------------------------------- config and mode

#[test]
fn default_config_is_dev_with_the_file_anchor() {
    let c = AnchorConfig::from_vars(vars(&[])).unwrap();
    assert_eq!(c.mode, AuditMode::Dev);
    assert!(!c.has_external());
    assert!(c.check().is_ok());
}

#[test]
fn production_refuses_the_file_anchor_alone() {
    let c = AnchorConfig::from_vars(vars(&[("DOS_AUDIT_MODE", "production")])).unwrap();
    assert_eq!(c.check(), Err(ConfigError::FileOnlyInProduction));
    let p = tmp("prod");
    let r = FileSink::open_configured(&p, &SECRET, &c);
    assert!(
        r.is_err(),
        "production sink started with only the file anchor"
    );
}

#[test]
fn production_with_a_remote_anchor_starts() {
    let srv = AnchorServer::start();
    let c = AnchorConfig::from_vars(vars(&[
        ("DOS_AUDIT_MODE", "production"),
        ("DOS_AUDIT_ANCHOR_URL", &srv.url("prod")),
    ]))
    .unwrap();
    assert!(c.check().is_ok());
    let p = tmp("prod-remote");
    let s = FileSink::open_configured(&p, &SECRET, &c).unwrap();
    s.append(b"{}").unwrap();
    assert!(srv.object("prod").is_some());
    assert_eq!(verify_remote(&p, &srv.url("prod")).unwrap().entries, 1);
}

#[test]
fn unknown_mode_and_bad_urls_are_refused() {
    for m in ["Production", "prod", "", "dev "] {
        assert!(
            AnchorConfig::from_vars(vars(&[("DOS_AUDIT_MODE", m)])).is_err(),
            "mode {m:?} accepted"
        );
    }
    for u in [
        "https://127.0.0.1:1/a",
        "ftp://127.0.0.1/a",
        "http://example.com/a",
        "http://10.0.0.1:80/a",
        "http:/127.0.0.1/a",
        "http://127.0.0.1:99999/a",
        "http://user@127.0.0.1/a",
        "",
    ] {
        assert!(
            AnchorConfig::from_vars(vars(&[("DOS_AUDIT_ANCHOR_URL", u)])).is_err(),
            "url {u:?} accepted"
        );
    }
    // A non-loopback plain-HTTP host needs the explicit opt-in.
    assert!(
        AnchorConfig::from_vars(vars(&[
            ("DOS_AUDIT_ANCHOR_URL", "http://anchor.internal:8080/a"),
            ("DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP", "1"),
        ]))
        .is_ok()
    );
}

// ---------------------------------------------------------------- remote anchor

#[test]
fn remote_anchor_round_trip_and_file_mirror() {
    let srv = AnchorServer::start();
    let p = tmp("rt");
    let s = FileSink::open_configured(&p, &SECRET, &remote_cfg(&srv.url("rt"))).unwrap();
    for _ in 0..3 {
        s.append(b"{}").unwrap();
    }
    let v = verify_remote(&p, &srv.url("rt")).unwrap();
    assert_eq!(v.entries, 3);
    // The file anchor is still written as a mirror for offline checks.
    let k = keys();
    let mut a = p.as_os_str().to_os_string();
    a.push(".anchor");
    let fa = read_anchor_file(Path::new(&a), &k, 0).unwrap().unwrap();
    assert_eq!(fa.seq, 2);
}

#[test]
fn remote_failures_fail_closed_on_append() {
    let srv = AnchorServer::start();
    let p = tmp("rfail");
    let s = FileSink::open_configured(&p, &SECRET, &remote_cfg(&srv.url("f"))).unwrap();
    s.append(b"{}").unwrap();
    let len = std::fs::metadata(&p).unwrap().len();
    for st in [500u16, 403, 301] {
        srv.force_status.store(st, Ordering::SeqCst);
        assert!(
            s.append(b"{}").is_err(),
            "append with remote {st} succeeded"
        );
        assert_eq!(
            std::fs::metadata(&p).unwrap().len(),
            len,
            "entry left after {st}"
        );
    }
    srv.force_status.store(0, Ordering::SeqCst);
    *srv.garbage.lock().unwrap() = Some(b"{\"seq\":0}".to_vec());
    assert!(s.append(b"{}").is_err(), "garbage head accepted");
    *srv.garbage.lock().unwrap() = None;
    s.append(b"{}").unwrap();
    assert_eq!(verify_remote(&p, &srv.url("f")).unwrap().entries, 2);
}

#[test]
fn unreachable_remote_fails_closed() {
    // Bind and drop: nothing listens on this port.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let url = format!("http://127.0.0.1:{port}/anchors/x");
    let p = tmp("unreach");
    let s = FileSink::open_configured(&p, &SECRET, &remote_cfg(&url)).unwrap();
    assert!(s.append(b"{}").is_err());
    assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
    assert!(verify_remote(&p, &url).is_err());
}

#[test]
fn remote_head_of_another_log_or_key_is_refused() {
    let srv = AnchorServer::start();
    let a = tmp("ida");
    let b = tmp("idb");
    let sa = FileSink::open_configured(&a, &SECRET, &remote_cfg(&srv.url("a"))).unwrap();
    let sb = FileSink::open_configured(&b, &SECRET, &remote_cfg(&srv.url("b"))).unwrap();
    sa.append(b"{}").unwrap();
    for _ in 0..3 {
        sb.append(b"{}").unwrap();
    }
    // An attacker with write access to the store copies b's signed head into a's slot.
    srv.set_object("a", srv.object("b").unwrap());
    assert!(read_external_head(&remote_cfg(&srv.url("a")), &keys(), 0).is_err());
    assert!(sa.append(b"{}").is_err());
    // A head signed by another key is refused too.
    let other = SigningKey::from_bytes(&[7u8; 32]);
    let forged = signed_named_head(
        &other,
        &srv.url("a"),
        &Head {
            seq: 0,
            entry_hash: "00".repeat(32),
        },
    )
    .unwrap();
    srv.set_object("a", forged);
    assert!(read_external_head(&remote_cfg(&srv.url("a")), &keys(), 0).is_err());
}

#[test]
fn remote_token_is_sent_and_never_logged_in_errors() {
    let srv = AnchorServer::start();
    let c = AnchorConfig::from_vars(vars(&[
        ("DOS_AUDIT_ANCHOR_URL", &srv.url("tok")),
        ("DOS_AUDIT_ANCHOR_TOKEN", "s3cr3t-token"),
    ]))
    .unwrap();
    assert!(!format!("{c:?}").contains("s3cr3t-token"));
    let p = tmp("tok");
    let s = FileSink::open_configured(&p, &SECRET, &c).unwrap();
    s.append(b"{}").unwrap();
    let reqs = srv.requests.lock().unwrap().clone();
    assert!(
        reqs.iter()
            .any(|r| r.contains("Authorization: Bearer s3cr3t-token"))
    );
}

// ---------------------------------------------------------------- transparency log (mock)

#[derive(Default)]
struct MockTlog {
    entries: Mutex<Vec<(String, Vec<u8>)>>,
}

impl TlogClient for MockTlog {
    fn upload(&self, body: &[u8]) -> Result<String, StoreError> {
        let mut e = self.entries.lock().unwrap();
        let uuid = format!("u{}", e.len());
        e.push((uuid.clone(), body.to_vec()));
        Ok(uuid)
    }
    fn search(&self, _kid: &str) -> Result<Vec<String>, StoreError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .iter()
            .map(|(u, _)| u.clone())
            .collect())
    }
    fn get(&self, uuid: &str) -> Result<Vec<u8>, StoreError> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .find(|(u, _)| u == uuid)
            .map(|(_, b)| b.clone())
            .ok_or(StoreError::Unavailable)
    }
}

impl TlogClient for &'static MockTlog {
    fn upload(&self, body: &[u8]) -> Result<String, StoreError> {
        (*self).upload(body)
    }
    fn search(&self, kid: &str) -> Result<Vec<String>, StoreError> {
        (*self).search(kid)
    }
    fn get(&self, uuid: &str) -> Result<Vec<u8>, StoreError> {
        (*self).get(uuid)
    }
}

fn leak_tlog() -> &'static MockTlog {
    Box::leak(Box::default())
}

#[test]
fn tlog_anchor_takes_the_highest_seq_and_ignores_replays() {
    let t = leak_tlog();
    let p = tmp("tlog");
    let anchor = TlogAnchor::new(t, "log-1", SigningKey::from_bytes(&SECRET));
    let s = FileSink::open_with_anchor(&p, &SECRET, Some(Box::new(anchor))).unwrap();
    for _ in 0..3 {
        s.append(b"{}").unwrap();
    }
    // Replay the first head into the transparency log: latest must not go back.
    let first = t.entries.lock().unwrap()[0].1.clone();
    t.upload(&first).unwrap();
    let anchor = TlogAnchor::new(t, "log-1", SigningKey::from_bytes(&SECRET));
    let h = anchor.latest().unwrap().unwrap();
    assert_eq!(h.seq, 2);
    // Roll the log back to one entry: the sink refuses, the verifier reports truncation.
    let b = std::fs::read(&p).unwrap();
    let first_line = b.split_inclusive(|c| *c == b'\n').next().unwrap().to_vec();
    std::fs::write(&p, first_line).unwrap();
    assert!(s.append(b"{}").is_err());
    let k = keys();
    let opts = VerifyOptions {
        keys: &k,
        now_unix_ms: 0,
        python_compat: false,
        anchor: Some(h),
    };
    assert_eq!(
        verify_file(&p, &opts).unwrap_err().kind,
        VerifyErrorKind::Truncated
    );
}

#[test]
fn tlog_anchor_ignores_foreign_logs_and_refuses_a_fork() {
    let t = leak_tlog();
    let key = || SigningKey::from_bytes(&SECRET);
    let other_log = TlogAnchor::new(t, "log-2", key());
    other_log
        .publish(&Head {
            seq: 9,
            entry_hash: "11".repeat(32),
        })
        .unwrap();
    // Junk in the transparency log (anyone can upload) is skipped.
    t.upload(b"not a head").unwrap();
    let mine = TlogAnchor::new(t, "log-1", key());
    assert_eq!(mine.latest().unwrap(), None);
    mine.publish(&Head {
        seq: 1,
        entry_hash: "22".repeat(32),
    })
    .unwrap();
    assert_eq!(mine.latest().unwrap().unwrap().seq, 1);
    // A second, different head at the same seq is a fork: refuse.
    mine.publish(&Head {
        seq: 1,
        entry_hash: "33".repeat(32),
    })
    .unwrap();
    assert!(mine.latest().is_err());
}

// ---------------------------------------------------------------- mirrored anchor

struct Failing;
impl AnchorSink for Failing {
    fn publish(&self, _h: &Head) -> Result<(), StoreError> {
        Err(StoreError::Unavailable)
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        Ok(None)
    }
}

#[test]
fn mirror_failure_is_tolerated_primary_failure_is_not() {
    let t = leak_tlog();
    let p = tmp("mirror");
    let m = MirroredAnchor::new(
        Box::new(TlogAnchor::new(t, "m", SigningKey::from_bytes(&SECRET))),
        vec![Box::new(Failing)],
    );
    let s = FileSink::open_with_anchor(&p, &SECRET, Some(Box::new(m))).unwrap();
    s.append(b"{}").unwrap();
    let q = tmp("mirror2");
    let m = MirroredAnchor::new(Box::new(Failing), vec![]);
    let s = FileSink::open_with_anchor(&q, &SECRET, Some(Box::new(m))).unwrap();
    assert!(s.append(b"{}").is_err());
    assert_eq!(std::fs::metadata(&q).unwrap().len(), 0);
}

// ---------------------------------------------------------------- E-A2 file identity

#[test]
fn hard_linked_log_is_refused_on_append() {
    let p = tmp("hl");
    let s = FileSink::open(&p, &SECRET).unwrap();
    s.append(b"{}").unwrap();
    let alias = p.with_file_name("alias.jsonl");
    std::fs::hard_link(&p, &alias).unwrap();
    for name in [&alias, &p] {
        let other = FileSink::open(name, &SECRET).unwrap();
        assert!(other.append(b"{}").is_err(), "append via {name:?}");
        assert!(other.repair_torn_tail().is_err(), "repair via {name:?}");
    }
    let before = std::fs::read(&p).unwrap();
    assert!(s.append(b"{}").is_err(), "append through a hard-linked log");
    assert_eq!(std::fs::read(&p).unwrap(), before);
    std::fs::remove_file(&alias).unwrap();
    s.append(b"{}").unwrap();
}

#[cfg(unix)]
#[test]
fn symlinked_path_shares_the_lock_of_the_real_file() {
    let p = tmp("sl");
    drop(FileSink::open(&p, &SECRET).unwrap());
    let link = p.with_file_name("link.jsonl");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    let a = std::sync::Arc::new(FileSink::open_with_anchor(&p, &SECRET, None).unwrap());
    let b = std::sync::Arc::new(FileSink::open_with_anchor(&link, &SECRET, None).unwrap());
    let mut hs = Vec::new();
    for t in 0..4 {
        let sink = if t % 2 == 0 { a.clone() } else { b.clone() };
        hs.push(std::thread::spawn(move || {
            for i in 0..30 {
                sink.append(format!(r#"{{"t":{t},"i":{i}}}"#).as_bytes())
                    .unwrap();
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    let k = keys();
    let opts = VerifyOptions {
        keys: &k,
        now_unix_ms: 0,
        python_compat: false,
        anchor: None,
    };
    assert_eq!(verify_file(&p, &opts).unwrap().entries, 120);
}
