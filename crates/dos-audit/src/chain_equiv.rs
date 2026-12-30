//! `chain::check_chain` (the proved walk) against `verify_bytes` (the shipped verifier) on signed
//! logs and their tamperings, with and without anchors. `verify_bytes` also checks what the walk
//! does not model (JSON, canonical form, signatures); on the chain's own refusals (seq, prev_hash,
//! entry_hash, anchor, truncation) and on acceptance the two must agree exactly.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_core::canon::{self, Value};
use dos_core::sign::SigningKey;
use dos_core::store::{AuditSink, KeyStore, StoreError};

use crate::anchor::Head;
use crate::chain::{ChainError, LinkError, check_chain};
use crate::entry::GENESIS;
use crate::sink::FileSink;
use crate::verify::{VerifyErrorKind, VerifyOptions, anchor_view, line_view, verify_bytes};

const SECRET: [u8; 32] = [9u8; 32];

struct Keys(String, [u8; 32]);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.0).then_some(self.1))
    }
}

fn log_lines(n: usize) -> Vec<String> {
    let dir = std::env::temp_dir().join(format!("dos-audit-chain-equiv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.log");
    let sink = FileSink::open(&path, &SECRET).unwrap();
    for i in 0..n {
        let e = format!(r#"{{"actor":"a","tool":"t{i}","verdict":"ALLOW"}}"#);
        sink.append(e.as_bytes()).unwrap();
    }
    let s = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    s.lines().map(String::from).collect()
}

fn bytes_of(lines: &[String]) -> Vec<u8> {
    let mut b = Vec::new();
    for l in lines {
        b.extend_from_slice(l.as_bytes());
        b.push(b'\n');
    }
    b
}

/// The walk's input: one view per line, or `None` if a line is not a JSON object (the walk
/// models only parsed lines).
fn views(lines: &[String]) -> Option<Vec<crate::chain::Line<String>>> {
    lines
        .iter()
        .map(|l| match canon::parse_strict(l.as_bytes()) {
            Ok(Value::Object(m)) => Some(line_view(&m, false)),
            _ => None,
        })
        .collect()
}

fn chain_kind(e: ChainError) -> VerifyErrorKind {
    match e {
        ChainError::Link(LinkError::SeqMismatch) => VerifyErrorKind::SeqMismatch,
        ChainError::Link(LinkError::PrevHashMismatch) => VerifyErrorKind::PrevHashMismatch,
        ChainError::Link(LinkError::Malformed) => VerifyErrorKind::Malformed,
        ChainError::Link(LinkError::HashMismatch) => VerifyErrorKind::HashMismatch,
        ChainError::AnchorMismatch => VerifyErrorKind::AnchorMismatch,
        ChainError::Truncated => VerifyErrorKind::Truncated,
    }
}

fn is_chain_kind(k: VerifyErrorKind) -> bool {
    matches!(
        k,
        VerifyErrorKind::SeqMismatch
            | VerifyErrorKind::PrevHashMismatch
            | VerifyErrorKind::Malformed
            | VerifyErrorKind::HashMismatch
            | VerifyErrorKind::AnchorMismatch
            | VerifyErrorKind::Truncated
    )
}

/// Replace the first occurrence of `from` in `s` by `to`; `None` if absent.
fn subst(s: &str, from: &str, to: &str) -> Option<String> {
    s.find(from)
        .map(|i| format!("{}{}{}", &s[..i], to, &s[i + from.len()..]))
}

/// Flip the first hex digit after `key`.
fn flip_after(s: &str, key: &str) -> Option<String> {
    let i = s.find(key)? + key.len();
    let c = s[i..].chars().next()?;
    let d = if c == '0' { '1' } else { '0' };
    Some(format!("{}{}{}", &s[..i], d, &s[i + c.len_utf8()..]))
}

fn tamperings(base: &[String]) -> Vec<(String, Vec<String>)> {
    let n = base.len();
    let mut out = vec![("original".to_string(), base.to_vec())];
    for k in 0..n {
        let mut v = base.to_vec();
        v.remove(k);
        out.push((format!("delete {k}"), v));
        let mut v = base.to_vec();
        v.insert(k, base[k].clone());
        out.push((format!("duplicate {k}"), v));
        if k + 1 < n {
            let mut v = base.to_vec();
            v.swap(k, k + 1);
            out.push((format!("swap {k}"), v));
        }
        let edits: [(&str, Option<String>); 4] = [
            (
                "seq+1",
                subst(
                    &base[k],
                    &format!("\"seq\":{k}"),
                    &format!("\"seq\":{}", k + 1),
                ),
            ),
            ("prev_hash", flip_after(&base[k], "\"prev_hash\":\"")),
            ("entry_hash", flip_after(&base[k], "\"entry_hash\":\"")),
            ("body", subst(&base[k], "\"tool\":\"t", "\"tool\":\"u")),
        ];
        for (what, e) in edits {
            let mut v = base.to_vec();
            v[k] = e.unwrap_or_else(|| panic!("edit {what} does not apply to line {k}"));
            out.push((format!("{what} at {k}"), v));
        }
        out.push((format!("first {k}"), base[..k].to_vec()));
    }
    out
}

fn hash_of_line(l: &str) -> String {
    match canon::parse_strict(l.as_bytes()) {
        Ok(Value::Object(m)) => crate::entry::str_field(&m, "entry_hash")
            .unwrap()
            .to_string(),
        _ => panic!("not an entry"),
    }
}

#[test]
fn check_chain_is_verify_bytes_on_the_chain() {
    let base = log_lines(5);
    let sk = SigningKey::from_bytes(&SECRET);
    let keys = Keys(sk.kid().to_hex(), sk.verifying_key().to_bytes());
    let anchors: Vec<Option<Head>> = vec![
        None,
        Some(Head {
            seq: 2,
            entry_hash: hash_of_line(&base[2]),
        }),
        Some(Head {
            seq: 2,
            entry_hash: hash_of_line(&base[3]),
        }),
        Some(Head {
            seq: 9,
            entry_hash: hash_of_line(&base[4]),
        }),
    ];
    let mut seen: Vec<String> = Vec::new();
    let mut cases = 0usize;
    for (name, lines) in tamperings(&base) {
        let Some(vs) = views(&lines) else { continue };
        for anchor in &anchors {
            cases += 1;
            let opts = VerifyOptions {
                keys: &keys,
                now_unix_ms: 0,
                python_compat: false,
                anchor: anchor.clone(),
            };
            let shipped = verify_bytes(&bytes_of(&lines), &opts);
            let proved = check_chain(&GENESIS.to_string(), &vs, &anchor_view(anchor.as_ref()));
            let ctx = format!("{name}, anchor {anchor:?}: shipped {shipped:?}, proved {proved:?}");
            match (&shipped, &proved) {
                (Ok(v), Ok(n)) => {
                    assert_eq!(v.entries, *n as u64, "{ctx}");
                    seen.push("accept".into());
                }
                (Ok(_), Err(_)) => panic!("shipped accepts what the proved walk refuses: {ctx}"),
                (Err(e), Ok(_)) => {
                    // only what the walk does not model may refuse a chain the walk accepts
                    assert!(!is_chain_kind(e.kind), "{ctx}");
                    seen.push(format!("{:?}", e.kind));
                }
                (Err(e), Err(c)) => {
                    if is_chain_kind(e.kind) {
                        assert_eq!(e.kind, chain_kind(*c), "{ctx}");
                    }
                    seen.push(format!("{:?}", e.kind));
                }
            }
        }
    }
    // non-vacuity: every outcome of the walk occurs
    for k in [
        "accept",
        "SeqMismatch",
        "PrevHashMismatch",
        "HashMismatch",
        "AnchorMismatch",
        "Truncated",
    ] {
        assert!(
            seen.iter().any(|s| s == k),
            "no case ended in {k} ({cases} cases)"
        );
    }
    println!("chain_equiv: {cases} cases agree");
}
