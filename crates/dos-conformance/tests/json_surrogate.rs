//! Regression for a fuzz finding (libFuzzer, CI run 46207437057): the input `" \udAeA"` has a
//! lone high surrogate right before the closing quote. The parser keeps it (documented
//! difference from serde_json, which refuses it with "unexpected end of hex escape"). It must
//! be accepted, round trip, and never be readable as a Rust string.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_conformance::json;

#[test]
fn lone_surrogate_before_the_closing_quote_is_kept_and_round_trips() {
    let text = r#"" \udAeA""#;
    let v = json::parse(text).unwrap();
    assert!(
        v.as_string().is_none(),
        "a lone surrogate must not become a Rust string"
    );
    let again = json::parse(&json::write(&v)).unwrap();
    assert_eq!(again, v);
    assert!(serde_json::from_str::<serde_json::Value>(text).is_err());
}

#[test]
fn a_truncated_hex_escape_is_still_refused() {
    // Not a surrogate: this must stay an error, which the fuzz harness relies on.
    assert!(json::parse(r#""\u12""#).is_err());
    assert!(json::parse(r#""\ud""#).is_err());
}
