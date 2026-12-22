//! Runs `tests/vectors/gate.json`: each vector names a mutation of a world with one valid
//! consent and the gate's expected verdict, reason, detail and asks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use dos_core::canon::{Value, parse_strict};

fn get<'a>(v: &'a Value, k: &str) -> &'a Value {
    match v {
        Value::Object(o) => &o.iter().find(|(n, _)| n == k).unwrap().1,
        _ => panic!("not an object"),
    }
}

fn opt(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        _ => panic!("bad field"),
    }
}

#[test]
fn every_gate_vector() {
    let text = include_bytes!("vectors/gate.json");
    let doc = parse_strict(text).unwrap();
    let Value::Array(vs) = get(&doc, "vectors") else {
        panic!()
    };
    assert!(vs.len() >= 50);
    let mut failures = Vec::new();
    for v in vs {
        let name = opt(get(v, "name")).unwrap();
        let w = common::mutate(&name);
        let d = w.decide();
        let asks: Vec<String> = match get(v, "asks") {
            Value::Array(a) => a.iter().map(|x| opt(x).unwrap()).collect(),
            _ => panic!(),
        };
        let got = (
            d.verdict.as_str().to_string(),
            d.reason.map(|r| r.code().to_string()),
            d.detail.map(|r| r.code().to_string()),
            d.asks.clone(),
        );
        let want = (
            opt(get(v, "verdict")).unwrap(),
            opt(get(v, "reason")),
            opt(get(v, "detail")),
            asks,
        );
        if got != want {
            failures.push(format!("{name}: got {got:?}, want {want:?}"));
        }
        // An ALLOW always names the consents relied on, one per needed person.
        if d.verdict == dos_core::verdict::Verdict::Allow {
            let n = dos_consent::needed(w.needs.as_ref().unwrap()).len();
            assert_eq!(d.relied_on.len(), n, "{name}");
        } else {
            assert!(d.relied_on.is_empty(), "{name}");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
