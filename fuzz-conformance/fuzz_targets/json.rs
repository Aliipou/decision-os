//! cargo fuzz run json -- -max_total_time=600   (Linux, nightly)
//!
//! Same properties as `fuzz/standalone` (`json_diff`), driven by libFuzzer:
//! no panic; write round trip; acceptance and value agreement with serde_json outside
//! the documented differences (duplicate keys, exponent range, lone surrogates, f64
//! overflow).
#![no_main]

use dos_conformance::json::{self, ErrorKind, Json};
use libfuzzer_sys::fuzz_target;

/// True if `s` contains a `\uD800` to `\uDFFF` escape. serde_json words the error for a lone
/// surrogate differently depending on what follows it ("lone leading surrogate", "unexpected
/// end of hex escape"), so this documented difference is decided from the input, not the text.
fn has_surrogate_escape(s: &str) -> bool {
    s.as_bytes().windows(6).any(|w| {
        w[0] == b'\\'
            && w[1] == b'u'
            && (w[2] == b'd' || w[2] == b'D')
            && matches!(w[3], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
            && w[4].is_ascii_hexdigit()
            && w[5].is_ascii_hexdigit()
    })
}

fn same(a: &Json, b: &serde_json::Value) -> bool {
    use serde_json::Value as V;
    match (a, b) {
        (Json::Null, V::Null) => true,
        (Json::Bool(x), V::Bool(y)) => x == y,
        (Json::String(_), V::String(s)) => a.as_string().as_deref() == Some(s.as_str()),
        (Json::Array(x), V::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q)),
        (Json::Object(m), V::Object(n)) => {
            m.len() == n.len()
                && m.iter().all(|(k, v)| {
                    k.to_string_strict()
                        .and_then(|k| n.get(&k))
                        .is_some_and(|w| same(v, w))
                })
        }
        (Json::Number(x), V::Number(y)) => {
            if y.is_u64() || y.is_i64() {
                json::parse(&y.to_string()).is_ok_and(|n| n == Json::Number(x.clone()))
            } else {
                true // f64: precision differs by design
            }
        }
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let ours = json::parse(s);
    let theirs = serde_json::from_str::<serde_json::Value>(s);
    match (&ours, &theirs) {
        (Ok(v), Ok(w)) => assert!(same(v, w), "value mismatch on {s:?}"),
        (Ok(_), Err(e)) => {
            let m = e.to_string();
            assert!(
                m.contains("surrogate")
                    || has_surrogate_escape(s)
                    || m.contains("out of range")
                    || m.contains("recursion"),
                "we accept, serde refuses ({m}): {s:?}"
            );
        }
        (Err(e), Ok(_)) => assert!(
            matches!(e.kind, ErrorKind::DuplicateKey | ErrorKind::NumberRange | ErrorKind::TooDeep),
            "we refuse ({e}), serde accepts: {s:?}"
        ),
        (Err(_), Err(_)) => {}
    }
    if let Ok(v) = ours {
        let w = json::write(&v);
        let v2 = json::parse(&w);
        assert!(v2.as_ref().is_ok_and(|v2| *v2 == v), "round trip {s:?} -> {w:?}");
        if let Ok(v2) = v2 {
            assert_eq!(json::write(&v2), w, "writer not idempotent");
        }
    }
});
