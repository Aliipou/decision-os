//! Tests added for mutants that cargo-mutants found surviving (.github/workflows/mutants.yml).
//! Each test names the mutant(s) it kills. Existing tests are unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use dos_audit::*;
use dos_core::canon::{self, Number, Value};
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};
use sha2::{Digest, Sha256};

const SECRET: [u8; 32] = [9u8; 32];
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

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
    let d = std::env::temp_dir().join(format!("dos-audit-mk-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.log")
}

fn opts(k: &Keys, compat: bool) -> VerifyOptions<'_> {
    VerifyOptions {
        keys: k,
        now_unix_ms: 0,
        python_compat: compat,
        anchor: None,
    }
}

fn num(f: f64) -> Value {
    Value::Number(Number::new(f).unwrap())
}

fn st(s: &str) -> Value {
    Value::String(s.to_string())
}

fn sha_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// JCS hash of the members, i.e. the `entry_hash` the Rust writer computes.
fn jcs_hash(members: &[(String, Value)]) -> String {
    sha_hex(&canon::to_jcs(&Value::Object(members.to_vec())).unwrap())
}

/// An independent implementation of the Python oracle's
/// `json.dumps(sort_keys=True, separators=(",", ":"))` for flat objects of strings and
/// numbers. `int_of_float` renders non-integral numbers truncated (only to build the
/// hash a mutant would accept).
fn legacy_hash(members: &[(String, Value)]) -> String {
    let mut sorted: Vec<&(String, Value)> = members.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let esc = |s: &str| {
        let mut o = String::from("\"");
        for c in s.chars() {
            if (' '..='~').contains(&c) && c != '"' && c != '\\' {
                o.push(c);
            } else {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    o.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
        o.push('"');
        o
    };
    let body: Vec<String> = sorted
        .iter()
        .map(|(k, v)| {
            let val = match v {
                Value::String(s) => esc(s),
                Value::Number(n) => format!("{}", n.get() as i64),
                _ => panic!("fixture uses strings and numbers only"),
            };
            format!("{}:{val}", esc(k))
        })
        .collect();
    sha_hex(format!("{{{}}}", body.join(",")).as_bytes())
}

/// One JSONL line: `members` plus the given entry_hash, JCS-encoded.
fn line(members: &[(String, Value)], entry_hash: &str) -> String {
    let mut m = members.to_vec();
    m.push(("entry_hash".into(), st(entry_hash)));
    let mut s = String::from_utf8(canon::to_jcs(&Value::Object(m)).unwrap()).unwrap();
    s.push('\n');
    s
}

fn entry(seq: f64, prev: &str, extra: &[(&str, Value)]) -> Vec<(String, Value)> {
    let mut m: Vec<(String, Value)> = extra
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    m.push(("seq".into(), num(seq)));
    m.push(("prev_hash".into(), st(prev)));
    m
}

fn no_anchor_sink(path: &Path) -> FileSink {
    FileSink::open_with_anchor(path, &SECRET, None).unwrap()
}

/// Kills verify.rs:144 `replace += with *= in verify_bytes` (line numbers in errors).
#[test]
fn verify_error_reports_the_failing_line() {
    let path = tmp("lineno");
    let sink = FileSink::open(&path, &SECRET).unwrap();
    for i in 0..3 {
        sink.append(format!(r#"{{"i":{i}}}"#).as_bytes()).unwrap();
    }
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"garbage\n");
    let e = verify_bytes(&bytes, &opts(&keys(), false)).unwrap_err();
    assert_eq!(
        e,
        VerifyError {
            line: Some(3),
            kind: VerifyErrorKind::Malformed
        }
    );
    assert_eq!(
        verify_bytes(&bytes[..bytes.len() - 8], &opts(&keys(), false))
            .unwrap()
            .entries,
        3
    );
}

/// Kills verify.rs:68 `replace <impl Display for VerifyError>::fmt with Ok(Default::default())`.
#[test]
fn verify_error_display() {
    let e = VerifyError {
        line: Some(2),
        kind: VerifyErrorKind::HashMismatch,
    };
    assert_eq!(e.to_string(), "hash_mismatch at line 2");
    let e = VerifyError {
        line: None,
        kind: VerifyErrorKind::Truncated,
    };
    assert_eq!(e.to_string(), "truncated");
}

/// Kills entry.rs legacy_hash_of / legacy_object / legacy_string mutants (75, 81, 85, 96
/// `!=`/`>`, 110): an oracle-written entry whose hash is the Python hash (it differs from
/// the JCS hash because of non-ASCII text) verifies in compat mode only.
#[test]
fn python_legacy_hash_is_accepted_in_compat_mode() {
    let m = entry(
        0.0,
        GENESIS,
        &[
            ("note", st("caf\u{e9} \u{1F600}")),
            ("n", num(MAX_SAFE)),
            ("a", st("x")),
        ],
    );
    let legacy = legacy_hash(&m);
    assert_ne!(
        legacy,
        jcs_hash(&m),
        "fixture must exercise the legacy path"
    );
    let bytes = line(&m, &legacy);
    let v = verify_bytes(bytes.as_bytes(), &opts(&keys(), true)).unwrap();
    assert_eq!(v.entries, 1);
    let e = verify_bytes(bytes.as_bytes(), &opts(&keys(), false)).unwrap_err();
    assert_eq!(e.kind, VerifyErrorKind::HashMismatch);
}

/// Kills entry.rs:96 `replace || with && in legacy_object`: a non-integral number has no
/// legacy encoding, so a hash computed over its truncation must not verify.
#[test]
fn legacy_hash_refuses_non_integral_numbers() {
    let m = entry(0.0, GENESIS, &[("x", num(1.5)), ("note", st("\u{e9}"))]);
    let truncated = legacy_hash(&m);
    let bytes = line(&m, &truncated);
    let e = verify_bytes(bytes.as_bytes(), &opts(&keys(), true)).unwrap_err();
    assert_eq!(e.kind, VerifyErrorKind::HashMismatch);
}

/// Kills entry.rs:43 `replace && with ||` (both): seq 0.5 and seq -1 are not sequence
/// numbers, even where 0 is expected.
#[test]
fn seq_must_be_a_non_negative_integer() {
    for bad in [0.5, -1.0] {
        let m = entry(bad, GENESIS, &[("a", st("x"))]);
        let bytes = line(&m, &jcs_hash(&m));
        let e = verify_bytes(bytes.as_bytes(), &opts(&keys(), true)).unwrap_err();
        assert_eq!(e.kind, VerifyErrorKind::SeqMismatch, "seq {bad}");
    }
}

fn two_line_log(path: &Path, seq0: f64, seq1: f64, prev1: Option<&str>) {
    let m0 = entry(seq0, GENESIS, &[("a", st("x"))]);
    let h0 = jcs_hash(&m0);
    let m1 = entry(seq1, prev1.unwrap_or(&h0), &[("a", st("y"))]);
    let h1 = jcs_hash(&m1);
    std::fs::write(path, format!("{}{}", line(&m0, &h0), line(&m1, &h1))).unwrap();
}

/// Kills entry.rs:54 `replace > with == / >= in seq_value`: the next sequence number may
/// be exactly 2^53-1.
#[test]
fn append_at_max_safe_sequence_number() {
    let path = tmp("maxseq");
    two_line_log(&path, MAX_SAFE - 2.0, MAX_SAFE - 1.0, None);
    let r = no_anchor_sink(&path).append(br#"{"a":"z"}"#).unwrap();
    assert_eq!(r.seq, 9_007_199_254_740_991);
}

/// Kills sink.rs:157 `replace || with && in scan_tail`: a one-line log must start at seq 0
/// AND chain to GENESIS.
#[test]
fn single_line_tail_must_be_genesis_at_seq_zero() {
    for (seq, prev) in [(1.0, GENESIS), (0.0, "ab")] {
        let path = tmp(&format!("single-{seq}"));
        let m = entry(seq, prev, &[("a", st("x"))]);
        std::fs::write(&path, line(&m, &jcs_hash(&m))).unwrap();
        assert_eq!(
            no_anchor_sink(&path).append(br#"{"a":"z"}"#).unwrap_err(),
            StoreError::Unavailable,
            "seq {seq} prev {prev}"
        );
    }
}

/// Kills sink.rs:169 `replace || with && in scan_tail`: the last line must follow its
/// predecessor in seq AND hash.
#[test]
fn tail_lines_must_chain_in_seq_and_hash() {
    let path = tmp("chain-hash");
    two_line_log(&path, 0.0, 1.0, Some("cd"));
    assert_eq!(
        no_anchor_sink(&path).append(b"{}").unwrap_err(),
        StoreError::Unavailable
    );
    let path = tmp("chain-seq");
    two_line_log(&path, 0.0, 2.0, None);
    assert_eq!(
        no_anchor_sink(&path).append(b"{}").unwrap_err(),
        StoreError::Unavailable
    );
}

/// Kills sink.rs:191 `replace != with == in parse_tail_line`: a tail line whose
/// entry_hash is neither its JCS nor its legacy hash is refused.
#[test]
fn tail_line_with_wrong_hash_is_refused() {
    let path = tmp("wronghash");
    let m = entry(0.0, GENESIS, &[("a", st("x"))]);
    std::fs::write(&path, line(&m, &"f".repeat(64))).unwrap();
    assert_eq!(
        no_anchor_sink(&path).append(b"{}").unwrap_err(),
        StoreError::Unavailable
    );
}

/// Kills sink.rs:269 `match guard h > a.seq -> false`, `> -> <`, and the three
/// `OwnKey::verifying_key` mutants (393): a log one entry ahead of its anchor (written,
/// then a crash before the anchor was published) is re-verified with the sink's own key
/// and appended to.
#[test]
fn log_ahead_of_anchor_is_reverified_and_extended() {
    let path = tmp("ahead");
    let sink = FileSink::open(&path, &SECRET).unwrap();
    sink.append(br#"{"a":1}"#).unwrap();
    sink.append(br#"{"a":2}"#).unwrap();
    drop(sink);
    // the "crash": an entry lands in the log but its head never reaches the anchor
    no_anchor_sink(&path).append(br#"{"a":3}"#).unwrap();
    let r = FileSink::open(&path, &SECRET)
        .unwrap()
        .append(br#"{"a":4}"#)
        .unwrap();
    assert_eq!(r.seq, 3);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        verify_bytes(&bytes, &opts(&keys(), false)).unwrap().entries,
        4
    );
}

/// Kills sink.rs:288 `replace > with >= in FileSink::append_locked`: an entry of exactly
/// MAX_ENTRY_BYTES is accepted, one byte more is not.
#[test]
fn entry_size_limit_is_inclusive() {
    let path = tmp("maxentry");
    let sink = no_anchor_sink(&path);
    let frame = br#"{"k":""}"#.len();
    let at = format!(r#"{{"k":"{}"}}"#, "a".repeat(1_048_576 - frame));
    assert_eq!(at.len(), 1_048_576);
    assert!(sink.append(at.as_bytes()).is_ok());
    let over = format!(r#"{{"k":"{}"}}"#, "a".repeat(1_048_576 - frame + 1));
    assert_eq!(
        sink.append(over.as_bytes()).unwrap_err(),
        StoreError::InvalidInput
    );
}

/// Kills sink.rs:83 `delete ! in FileSink::open_with_anchor`: missing parent directories
/// are created.
#[test]
fn open_creates_missing_parent_directories() {
    let base = tmp("nested");
    let path = base.parent().unwrap().join("a").join("b").join("audit.log");
    let sink = FileSink::open(&path, &SECRET).unwrap();
    assert_eq!(sink.append(b"{}").unwrap().seq, 0);
    assert!(path.exists());
}

/// Kills anchor.rs:119 `match guard NotFound -> true in read_anchor_file`: only a missing
/// file means "no anchor"; any other read error is Io.
#[test]
fn unreadable_anchor_is_an_error_not_absent() {
    let dir = tmp("anchordir").parent().unwrap().join("anchor-is-a-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let e = read_anchor_file(&dir, &keys(), 0).unwrap_err();
    assert_eq!(e.kind, VerifyErrorKind::Io);
    let missing = dir.join("nope");
    assert_eq!(read_anchor_file(&missing, &keys(), 0).unwrap(), None);
}

/// A one-line log whose single (hash-valid, unsigned) line makes the file exactly
/// `size` bytes long.
fn one_long_line(path: &Path, size: usize) {
    let fill = |n: usize| entry(0.0, GENESIS, &[("a", st(&"a".repeat(n)))]);
    let probe = line(&fill(0), &jcs_hash(&fill(0))).len();
    let m = fill(size - probe);
    let text = line(&m, &jcs_hash(&m));
    assert_eq!(text.len(), size);
    std::fs::write(path, text).unwrap();
}

/// Kills sink.rs:382 `replace > with == / >= in read_tail`: a last line that needs just
/// over MAX_TAIL_BYTES (4 MiB) of reading, but no more than one further chunk, is read.
#[test]
fn tail_read_limit_is_strictly_greater_than_four_mib() {
    let path = tmp("tail-at-limit");
    one_long_line(&path, (4 << 20) + 1000);
    let head = no_anchor_sink(&path).head().unwrap().unwrap();
    assert_eq!(head.seq, 0);
}

/// Kills sink.rs:372 `replace += with *= in read_tail`: the running total must grow, or a
/// last line longer than the limit is read whole instead of being refused.
#[test]
fn tail_longer_than_the_limit_is_refused() {
    let path = tmp("tail-over-limit");
    one_long_line(&path, 5 << 20);
    assert_eq!(
        no_anchor_sink(&path).head().unwrap_err(),
        StoreError::Unavailable
    );
}
