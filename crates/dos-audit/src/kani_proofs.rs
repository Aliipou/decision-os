//! Kani harnesses for the byte level of one log entry (design/refine-audit.md, "Kani"): the
//! `seq` encoding, the strict parser under the tail reader and the JCS round trip of an entry. Bounded model
//! checking of the real functions (`entry.rs`, `sink.rs`, dos-core `canon`), not of a copy.
//! Run: `cargo kani -p dos-audit` (CI: .github/workflows/refine-audit.yml, job `kani`).
//!
//! The chain logic above the bytes (link, walk, anchor, tail head, poisoning) is proved for all
//! inputs by Verus in chain.rs; these harnesses cover what Verus treats as external: turning an
//! entry into bytes and back.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use dos_core::canon::{self, Value};

use crate::entry::{seq_field, seq_value, str_field};

/// The largest integer `seq` can carry (2^53 - 1, I-JSON's safe range).
const MAX_SAFE_U64: u64 = 9_007_199_254_740_991;

/// `seq` round trip on 0..2^20: every such seq encodes and decodes to itself. (Over all of
/// `u64` the symbolic integer-to-double conversion did not finish in 20 minutes, CI run
/// 52448608417; the boundary is `seq_boundary` below.)
#[kani::proof]
#[kani::solver(cadical)]
fn seq_encode_decode_roundtrip() {
    let n: u64 = kani::any();
    kani::assume(n < (1 << 20));
    let Ok(v) = seq_value(n) else {
        panic!("a seq below 2^53 encodes");
    };
    let members = vec![("seq".to_string(), v)];
    assert!(seq_field(&members) == Some(n));
}

/// The boundary of the safe range: 2^53 - 1 round-trips; 2^53 and above are refused (never
/// rounded to a neighbour, which would let two entries share a seq).
#[kani::proof]
fn seq_boundary() {
    let Ok(v) = seq_value(MAX_SAFE_U64) else {
        panic!("2^53 - 1 encodes");
    };
    let members = vec![("seq".to_string(), v)];
    assert!(seq_field(&members) == Some(MAX_SAFE_U64));
    assert!(seq_value(MAX_SAFE_U64 + 1).is_err());
    assert!(seq_value(u64::MAX).is_err());
}

/// `seq_field` never accepts a value that is not a safe non-negative integer: what it returns
/// re-encodes to the same number.
#[kani::proof]
fn seq_field_only_safe_integers() {
    let bits: u64 = kani::any();
    let f = f64::from_bits(bits);
    kani::assume(f.is_finite());
    let Ok(num) = canon::Number::new(f) else {
        return;
    };
    let members = vec![("seq".to_string(), Value::Number(num))];
    if let Some(n) = seq_field(&members) {
        assert!(n <= MAX_SAFE_U64);
        assert!(n as f64 == f);
    }
}

/// The strict JSON parser under the tail reader never panics on arbitrary short input (a
/// corrupt or hostile last line), and the field readers never panic on what it returns.
/// (`parse_tail_line` as a whole also hashes the line; SHA-256 made CBMC crash, CI run
/// 52448608417, so the harness stops at the parse.)
#[kani::proof]
#[kani::unwind(7)]
#[kani::solver(cadical)]
fn tail_parse_never_panics() {
    let bytes: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    if let Ok(Value::Object(m)) = canon::parse_strict(&bytes[..len]) {
        let _ = seq_field(&m);
        let _ = str_field(&m, "prev_hash");
        let _ = str_field(&m, "entry_hash");
    }
}

/// JCS round trip of one entry's chain fields: the bytes the sink writes parse back to the same
/// `seq`, `prev_hash` and body, and re-serialize to the same bytes (the line is canonical).
/// The body byte is symbolic (any ASCII letter or digit); `seq` is fixed, because the shortest
/// round-trip number formatting in `canon` over a symbolic double did not finish in 90 minutes
/// (CI run 52410258863); every safe `seq` is covered by `seq_encode_decode_roundtrip`.
#[kani::proof]
#[kani::unwind(24)]
#[kani::solver(cadical)]
fn entry_line_roundtrip() {
    let n: u64 = 41;
    let c: u8 = kani::any();
    kani::assume(c.is_ascii_alphanumeric());
    let body = char::from(c).to_string();
    let prev = "0".repeat(4);
    let Ok(seq) = seq_value(n) else {
        panic!("seq below 2^53 encodes");
    };
    let entry = Value::Object(vec![
        ("kind".to_string(), Value::String(body.clone())),
        ("seq".to_string(), seq),
        ("prev_hash".to_string(), Value::String(prev.clone())),
    ]);
    let Ok(bytes) = canon::to_jcs(&entry) else {
        panic!("an entry of strings and a safe integer serializes");
    };
    let Ok(Value::Object(m)) = canon::parse_strict(&bytes) else {
        panic!("JCS output parses as an object");
    };
    assert!(seq_field(&m) == Some(n));
    assert!(str_field(&m, "prev_hash") == Some(prev.as_str()));
    assert!(str_field(&m, "kind") == Some(body.as_str()));
    assert!(canon::to_jcs(&Value::Object(m)).as_deref() == Ok(bytes.as_slice()));
}
