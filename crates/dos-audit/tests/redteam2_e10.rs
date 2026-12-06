//! E10 (design/e10-audit.md, owner decisions E-A1, E-A2, E-A3 of 2026-12-02): the red-team-2
//! findings that were accepted limits (`h04`, `h07`, `a02b`, `a03b`, `a04` in
//! `redteam2.rs`, which stays unedited) re-run here against the decided fixes: an external
//! anchor, one link per log, and a trust root for `--python-compat`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dos_audit::*;
use dos_core::sign::{SigningKey, hex_encode};
use dos_core::store::{AuditSink, KeyStore, StoreError};
use sha2::{Digest, Sha256};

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
    let d = std::env::temp_dir().join(format!("dos-audit-rt2-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.jsonl")
}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    PathBuf::from(o)
}

fn anchor_of(p: &Path) -> PathBuf {
    suffixed(p, ".anchor")
}

fn opts(k: &Keys, compat: bool, anchor: Option<Head>) -> VerifyOptions<'_> {
    VerifyOptions {
        keys: k,
        now_unix_ms: 0,
        python_compat: compat,
        anchor,
    }
}

fn fill(path: &Path, n: usize) -> FileSink {
    let sink = FileSink::open(path, &SECRET).unwrap();
    for i in 0..n {
        let e = format!(r#"{{"actor":"a","tool":"t{i}","verdict":"ALLOW"}}"#);
        sink.append(e.as_bytes()).unwrap();
    }
    sink
}

fn anchored_verify(p: &Path, compat: bool) -> Result<Verified, VerifyError> {
    let k = keys();
    verify_file_with_anchor_file(p, &anchor_of(p), opts(&k, compat, None))
}

/// Keeps the first `n` lines of the log (byte-exact).
fn keep_lines(p: &Path, n: usize) {
    let b = std::fs::read(p).unwrap();
    let mut out = Vec::new();
    for l in b.split_inclusive(|c| *c == b'\n').take(n) {
        out.extend_from_slice(l);
    }
    std::fs::write(p, out).unwrap();
}

/// Config with an external (remote HTTP) anchor; the file anchor stays as a mirror.
fn external(url: &str) -> AnchorConfig {
    AnchorConfig::from_vars(|k: &str| (k == "DOS_AUDIT_ANCHOR_URL").then(|| url.to_string()))
        .unwrap()
}

fn fill_external(path: &Path, url: &str, n: usize) -> FileSink {
    let sink = FileSink::open_configured(path, &SECRET, &external(url)).unwrap();
    for i in 0..n {
        let e = format!(r#"{{"actor":"a","tool":"t{i}","verdict":"ALLOW"}}"#);
        sink.append(e.as_bytes()).unwrap();
    }
    sink
}

/// Strict verification against the head held by the external anchor at `url`.
fn external_verify(p: &Path, url: &str) -> Result<Verified, VerifyError> {
    let k = keys();
    let head = read_external_head(&external(url), &k, 0)?;
    assert!(head.is_some(), "the external anchor holds no head");
    verify_file(p, &opts(&k, false, head))
}

fn pubhex() -> String {
    hex_encode(&SigningKey::from_bytes(&SECRET).verifying_key().to_bytes())
}

fn cli(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_dos-audit"))
        .args(args)
        .output()
        .unwrap()
}

/// The oracle's `json.dumps(entry)` line and `_hash` (sorted, compact, ASCII).
fn python_minted_line(seq: u64, prev: &str, tool: &str) -> String {
    let body = format!(
        r#""actor":"evil","executed":true,"payload_digest":null,"prev_hash":"{prev}","reason":"minted","seq":{seq},"tool":"{tool}","ts":"2026-01-01T00:00:00+00:00","verdict":"ALLOW""#
    );
    let h = hex_encode(&Sha256::digest(format!("{{{body}}}").as_bytes()));
    format!(
        r#"{{"seq": {seq}, "ts": "2026-01-01T00:00:00+00:00", "actor": "evil", "tool": "{tool}", "verdict": "ALLOW", "reason": "minted", "executed": true, "payload_digest": null, "prev_hash": "{prev}", "entry_hash": "{h}"}}"#
    )
}

#[test]
fn h04_anchor_rollback_with_matching_truncation_verifies() {
    // E-A1 (decided 2026-12-02): with an external anchor configured, rolling back the log
    // and the file anchor together is detected. The file-only limit is kept documented in
    // `h04_file_only_limit_is_documented`.
    let srv = support::AnchorServer::start();
    let url = srv.url("h04");
    let p = tmp("h04");
    let s = fill_external(&p, &url, 2);
    let old_anchor = std::fs::read(anchor_of(&p)).unwrap();
    for _ in 0..3 {
        s.append(b"{}").unwrap();
    }
    keep_lines(&p, 2);
    std::fs::write(anchor_of(&p), old_anchor).unwrap();
    let v = external_verify(&p, &url);
    assert!(
        v.is_err(),
        "rolled-back anchor + truncated log verifies: {v:?}"
    );
    assert_eq!(v.unwrap_err().kind, VerifyErrorKind::Truncated);
    // The sink refuses to continue the rolled-back log too.
    assert!(s.append(b"{}").is_err());
}

#[test]
fn h04_file_only_limit_is_documented() {
    // The accepted limit of the file anchor alone (ESCALATION.md E10, E-A1): a rollback of
    // log and anchor file together verifies. This is why production mode refuses to start
    // with only the file anchor.
    let p = tmp("h04f");
    let s = fill(&p, 2);
    let old_anchor = std::fs::read(anchor_of(&p)).unwrap();
    for _ in 0..3 {
        s.append(b"{}").unwrap();
    }
    keep_lines(&p, 2);
    std::fs::write(anchor_of(&p), old_anchor).unwrap();
    assert!(
        anchored_verify(&p, false).is_ok(),
        "file-only rollback is now detected: update ESCALATION.md E10 and this test"
    );
    let prod = AnchorConfig::from_vars(|k: &str| {
        (k == "DOS_AUDIT_MODE").then(|| "production".to_string())
    })
    .unwrap();
    assert_eq!(prod.check(), Err(ConfigError::FileOnlyInProduction));
    assert!(FileSink::open_configured(tmp("h04p"), &SECRET, &prod).is_err());
}

#[test]
fn h07_hard_linked_log_path_forks_the_chain() {
    // E-A2 (decided 2026-12-02): a log with more than one hard link is refused on every
    // append (checked on the handle, under the lock), so two names never fork the chain.
    // `h07b` pins the refusal itself.
    let p = tmp("h07");
    drop(FileSink::open(&p, &SECRET).unwrap());
    let alias = p.with_file_name("alias.jsonl");
    std::fs::hard_link(&p, &alias).unwrap();
    let a = Arc::new(FileSink::open_with_anchor(&p, &SECRET, None).unwrap());
    let b = Arc::new(FileSink::open_with_anchor(&alias, &SECRET, None).unwrap());
    let mut hs = Vec::new();
    for t in 0..4 {
        let sink = if t % 2 == 0 { a.clone() } else { b.clone() };
        hs.push(std::thread::spawn(move || {
            for i in 0..40 {
                let _ = sink.append(format!(r#"{{"t":{t},"i":{i}}}"#).as_bytes());
            }
        }));
    }
    for h in hs {
        h.join().unwrap();
    }
    let k = keys();
    let v = verify_file(&p, &opts(&k, false, None));
    assert!(v.is_ok(), "two lock files for one log: chain forked: {v:?}");
}

#[test]
fn h07b_hard_linked_log_refuses_every_append_until_unlinked() {
    // E-A2: the refusal behind h07. Appends through either name fail and write nothing;
    // removing the second link makes the log writable again with its chain intact.
    let p = tmp("h07b");
    let s = FileSink::open(&p, &SECRET).unwrap();
    s.append(b"{}").unwrap();
    let alias = p.with_file_name("alias.jsonl");
    std::fs::hard_link(&p, &alias).unwrap();
    let b = FileSink::open(&alias, &SECRET).unwrap();
    let before = std::fs::read(&p).unwrap();
    assert!(s.append(b"{}").is_err(), "append through the original name");
    assert!(b.append(b"{}").is_err(), "append through the hard link");
    assert!(
        FileSink::open_with_anchor(&p, &SECRET, None)
            .unwrap()
            .append(b"{}")
            .is_err(),
        "append through an unanchored sink"
    );
    assert_eq!(std::fs::read(&p).unwrap(), before, "bytes written");
    std::fs::remove_file(&alias).unwrap();
    s.append(b"{}").unwrap();
    assert_eq!(anchored_verify(&p, false).unwrap().entries, 2);
}

#[test]
fn a02b_whole_log_and_anchor_substituted_from_another_log_with_the_same_key() {
    // E-A1 (decided 2026-12-02): each log has its own external anchor (its own URL, which is
    // also the log id inside the signed head), so a log+anchor pair copied from another log
    // under the same key is detected.
    let srv = support::AnchorServer::start();
    let (ua, ub) = (srv.url("a02c"), srv.url("a02d"));
    let a = tmp("a02c");
    let b = tmp("a02d");
    drop(fill_external(&a, &ua, 6));
    let sb = FileSink::open_configured(&b, &SECRET, &external(&ub)).unwrap();
    sb.append(br#"{"tool":"harmless"}"#).unwrap();
    std::fs::copy(&b, &a).unwrap();
    std::fs::copy(anchor_of(&b), anchor_of(&a)).unwrap();
    let v = external_verify(&a, &ua);
    assert!(
        v.is_err(),
        "log+anchor of another log with the same key verified: {v:?}"
    );
    // Copying b's external head into a's slot does not help: the log id is signed.
    srv.set_object("a02c", srv.object("a02d").unwrap());
    assert!(read_external_head(&external(&ua), &keys(), 0).is_err());
}

#[test]
fn a03b_old_anchor_with_matching_truncation_through_the_cli() {
    // E-A1 (decided 2026-12-02): the CLI checks the external anchor (`--anchor-url`).
    let srv = support::AnchorServer::start();
    let url = srv.url("a03c");
    let p = tmp("a03c");
    let s = fill_external(&p, &url, 2);
    let old = std::fs::read(anchor_of(&p)).unwrap();
    s.append(b"{}").unwrap();
    // Old anchor + log truncated to it, through the CLI.
    keep_lines(&p, 2);
    std::fs::write(anchor_of(&p), &old).unwrap();
    let ap = anchor_of(&p);
    let o = cli(&[
        "verify",
        p.to_str().unwrap(),
        "--key",
        &pubhex(),
        "--anchor-file",
        ap.to_str().unwrap(),
        "--anchor-url",
        &url,
    ]);
    assert_ne!(
        o.status.code(),
        Some(0),
        "CLI accepted a replayed old anchor + truncated log"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("truncated"));
}

#[test]
fn a04_log_minted_from_the_python_recipe() {
    let p = tmp("a04");
    let l0 = python_minted_line(0, GENESIS, "rm");
    let v0: serde_json::Value = serde_json::from_str(&l0).unwrap();
    let l1 = python_minted_line(1, v0["entry_hash"].as_str().unwrap(), "exfil");
    std::fs::write(&p, format!("{l0}\n{l1}\n")).unwrap();
    let k = keys();
    assert!(
        verify_file(&p, &opts(&k, false, None)).is_err(),
        "strict accepted"
    );
    assert_eq!(
        anchored_verify(&p, true).unwrap_err().kind,
        VerifyErrorKind::AnchorMissing
    );
    // The sink continues the minted log and the real key signs on top of it.
    let s = FileSink::open(&p, &SECRET).unwrap();
    let r = s.append(br#"{"tool":"legit"}"#);
    let v = anchored_verify(&p, true);
    let o = cli(&[
        "verify",
        p.to_str().unwrap(),
        "--key",
        &pubhex(),
        "--python-compat",
    ]);
    // E-A3 (decided 2026-12-02): `--python-compat` needs a trust root (an anchor or a
    // signed import manifest); without one it refuses.
    assert_ne!(
        o.status.code(),
        Some(0),
        "compat verification without anchor or manifest accepted a keyless minted log"
    );
    assert!(
        r.is_err() && v.is_err(),
        "keyless minted log: sink signed onto it ({r:?}); compat+anchor {v:?}"
    );
}
