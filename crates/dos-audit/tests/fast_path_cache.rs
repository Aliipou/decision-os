//! D-40 PR A: the sink skips re-reading the tail and re-checking the anchor signature only
//! when the disk holds exactly the bytes it last wrote or verified. These tests break the
//! disk in the ways the cache could miss and require the same answer as a sink with no
//! cache (a fresh `FileSink`, which reads everything, as before PR A).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use dos_audit::{FileSink, VerifyOptions, verify_file_with_anchor_file};
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};

const SECRET: [u8; 32] = [7u8; 32];

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-audit-fpa-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn anchor_of(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(".anchor");
    PathBuf::from(s)
}

fn entry(i: usize) -> Vec<u8> {
    format!(r#"{{"actor":"a","tool":"t{i}","verdict":"ALLOW","executed":true}}"#).into_bytes()
}

/// A sink with `n` entries, every one appended through it (its cache is warm).
fn warm(p: &Path, n: usize) -> FileSink {
    let s = FileSink::open(p, &SECRET).unwrap();
    for i in 0..n {
        s.append(&entry(i)).unwrap();
    }
    s
}

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

fn verifies(p: &Path) -> bool {
    let vk = SigningKey::from_bytes(&SECRET).verifying_key();
    let keys = Keys(vk.kid().to_hex(), vk.to_bytes());
    verify_file_with_anchor_file(
        p,
        &anchor_of(p),
        VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: false,
            anchor: None,
        },
    )
    .is_ok()
}

/// Byte offsets where line `i` (0-based) starts and ends (newline excluded).
fn line_span(bytes: &[u8], i: usize) -> (usize, usize) {
    let mut start = 0;
    for _ in 0..i {
        start += bytes[start..].iter().position(|b| *b == b'\n').unwrap() + 1;
    }
    let end = start + bytes[start..].iter().position(|b| *b == b'\n').unwrap();
    (start, end)
}

#[test]
fn edit_of_the_previous_line_is_seen_with_a_warm_cache() {
    // scan_tail checks the last two lines; the cache must not narrow that to one.
    let p = tmp("prev");
    let s = warm(&p, 3);
    let mut b = std::fs::read(&p).unwrap();
    let (start, end) = line_span(&b, 1);
    let pos = start + b[start..end].windows(3).position(|w| w == b"\"t1").unwrap() + 2;
    b[pos] = b'9'; // "t1" -> "t9": same length, the line no longer matches its hash
    std::fs::write(&p, &b).unwrap();
    assert_eq!(s.append(&entry(9)), Err(StoreError::Unavailable));
    assert_eq!(std::fs::read(&p).unwrap(), b, "a refused append leaves the file alone");
}

#[test]
fn a_broken_line_boundary_before_the_tail_is_seen() {
    let p = tmp("boundary");
    let s = warm(&p, 3);
    let mut b = std::fs::read(&p).unwrap();
    let (_, end0) = line_span(&b, 0);
    b[end0] = b' '; // lines 0 and 1 merge: the tail no longer starts a line
    std::fs::write(&p, &b).unwrap();
    assert_eq!(s.append(&entry(9)), Err(StoreError::Unavailable));
}

#[test]
fn same_length_rewrite_of_the_last_line_is_seen() {
    let p = tmp("last");
    let s = warm(&p, 3);
    let mut b = std::fs::read(&p).unwrap();
    let (start, end) = line_span(&b, 2);
    let pos = start + b[start..end].windows(3).position(|w| w == b"\"t2").unwrap() + 2;
    b[pos] = b'8';
    std::fs::write(&p, &b).unwrap();
    assert_eq!(s.append(&entry(9)), Err(StoreError::Unavailable));
}

#[test]
fn truncation_under_a_warm_cache_is_refused() {
    let p = tmp("trunc");
    let s = warm(&p, 3);
    let b = std::fs::read(&p).unwrap();
    let (start, _) = line_span(&b, 2);
    std::fs::write(&p, &b[..start]).unwrap(); // drop the anchored last entry
    assert_eq!(s.append(&entry(9)), Err(StoreError::Unavailable));
}

#[test]
fn a_replaced_anchor_is_checked_in_full() {
    let p = tmp("anchor-garbage");
    let s = warm(&p, 2);
    let a = anchor_of(&p);
    let mut b = std::fs::read(&a).unwrap();
    let last = b.len() - 3;
    b[last] ^= 0x01; // a signature hex digit changes: same length, invalid signature
    std::fs::write(&a, &b).unwrap();
    assert_eq!(s.append(&entry(9)), Err(StoreError::Unavailable));
    std::fs::write(&a, b"garbage\n").unwrap();
    assert_eq!(s.append(&entry(9)), Err(StoreError::Unavailable));
}

#[test]
fn two_sinks_on_one_log_interleave_and_the_log_verifies() {
    // Another writer's append changes the log under this sink's cache: it must miss.
    let p = tmp("two");
    let a = FileSink::open(&p, &SECRET).unwrap();
    let b = FileSink::open(&p, &SECRET).unwrap();
    for i in 0..20 {
        let s = if i % 3 == 0 { &a } else { &b };
        assert_eq!(s.append(&entry(i)).unwrap().seq, i as u64);
    }
    assert!(verifies(&p));
}

/// Deterministic pseudo-random numbers (no dependency).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

/// Differential: a sink with a warm cache and a fresh sink (no cache, the pre-PR-A path)
/// see the same damaged log and anchor; both must accept or both refuse, and leave
/// identical bytes (Ed25519 signing is deterministic).
#[test]
fn warm_cache_answers_exactly_like_a_fresh_sink_on_damaged_logs() {
    let mut rng = Lcg(0x5eed);
    let mut accepted = 0;
    let mut refused = 0;
    for case in 0..160 {
        let pa = tmp(&format!("diff-a-{case}"));
        let pb = tmp(&format!("diff-b-{case}"));
        let sa = warm(&pa, 4);
        let log = std::fs::read(&pa).unwrap();
        let anc = std::fs::read(anchor_of(&pa)).unwrap();
        // Damage: mostly near the end (where the cache looks), sometimes anywhere.
        let mut dlog = log.clone();
        let mut danc = anc.clone();
        let near = log.len().saturating_sub(log.len() / 2);
        let pick = |rng: &mut Lcg, lo: usize, hi: usize| lo + (rng.next() as usize) % (hi - lo);
        match rng.next() % 6 {
            0 => {
                let i = pick(&mut rng, near, dlog.len());
                dlog[i] ^= 1 << (rng.next() % 8);
            }
            1 => {
                let i = pick(&mut rng, 0, dlog.len());
                dlog[i] ^= 1 << (rng.next() % 8);
            }
            2 => {
                let i = pick(&mut rng, near, dlog.len());
                dlog.truncate(i);
            }
            3 => dlog.extend_from_slice(b"x\n"),
            4 => {
                let i = pick(&mut rng, 0, danc.len());
                danc[i] ^= 1 << (rng.next() % 8);
            }
            _ => {} // no damage: both must accept
        }
        std::fs::write(&pa, &dlog).unwrap();
        std::fs::write(anchor_of(&pa), &danc).unwrap();
        std::fs::write(&pb, &dlog).unwrap();
        std::fs::write(anchor_of(&pb), &danc).unwrap();
        let sb = FileSink::open(&pb, &SECRET).unwrap();
        let ra = sa.append(&entry(99));
        let rb = sb.append(&entry(99));
        assert_eq!(ra, rb, "case {case}: warm and fresh sinks disagree");
        assert_eq!(
            std::fs::read(&pa).unwrap(),
            std::fs::read(&pb).unwrap(),
            "case {case}: logs differ"
        );
        if ra.is_ok() {
            accepted += 1;
        } else {
            refused += 1;
        }
        let _ = std::fs::remove_dir_all(pa.parent().unwrap());
        let _ = std::fs::remove_dir_all(pb.parent().unwrap());
    }
    // The damage must exercise both outcomes, or the test proves nothing.
    assert!(accepted > 10 && refused > 10, "accepted {accepted}, refused {refused}");
}
