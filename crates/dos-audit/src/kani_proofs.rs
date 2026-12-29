//! Kani harnesses for the byte level of one log entry (design/refine-audit.md, "Kani"): the
//! `seq` encoding, the tail-line parser and the JCS round trip of an entry. Bounded model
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

/// `seq` round trip: every seq in the safe range encodes, and decodes to itself; every seq above
/// it is refused (never silently rounded to a neighbour, which would let two entries share a seq).
#[kani::proof]
fn seq_encode_decode_roundtrip() {
    let n: u64 = kani::any();
    match seq_value(n) {
        Ok(v) => {
            assert!(n <= MAX_SAFE_U64);
            let members = vec![("seq".to_string(), v)];
            assert!(seq_field(&members) == Some(n));
        }
        Err(_) => assert!(n > MAX_SAFE_U64),
    }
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

/// The tail parser never panics on arbitrary short input (a corrupt or hostile last line): it
/// returns a tail or an error, nothing else.
#[kani::proof]
#[kani::unwind(8)]
fn parse_tail_line_never_panics() {
    let bytes: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let _ = crate::sink::parse_tail_line(&bytes[..len]);
}

/// JCS round trip of one entry's chain fields: the bytes the sink writes parse back to the same
/// `seq`, `prev_hash` and body, and re-serialize to the same bytes (the line is canonical).
/// The body byte is symbolic (any ASCII letter or digit); `seq` is fixed, because the shortest
/// round-trip number formatting in `canon` over a symbolic double did not finish in 90 minutes
/// (CI run 52410258863); every safe `seq` is covered by `seq_encode_decode_roundtrip`.
#[kani::proof]
#[kani::unwind(24)]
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
