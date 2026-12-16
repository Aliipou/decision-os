//! `dos_pep::unknown_outcomes` on arbitrary parsed audit entries (a JSON array): never
//! panics, and every hash it returns is the `entry_hash` of an `intent` entry that no
//! `outcome` entry closes.
#![no_main]

use dos_core::canon::{Value, parse_strict};
use libfuzzer_sys::fuzz_target;

fn field<'a>(e: &'a Value, k: &str) -> Option<&'a str> {
    let Value::Object(o) = e else { return None };
    match o.iter().find(|(n, _)| n == k).map(|(_, v)| v) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(Value::Array(entries)) = parse_strict(data) else {
        return;
    };
    for h in dos_pep::unknown_outcomes(&entries) {
        assert!(
            entries.iter().any(|e| field(e, "kind") == Some("intent")
                && field(e, "entry_hash") == Some(h.as_str()))
        );
        assert!(
            !entries.iter().any(|e| field(e, "kind") == Some("outcome")
                && field(e, "intent_hash") == Some(h.as_str()))
        );
    }
});
