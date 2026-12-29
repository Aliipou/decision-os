//! Setup errors found in review: one person named twice as holder of one thing.
#![allow(clippy::unwrap_used)]
use dos_cell::{hex, load};
use ed25519_dalek::SigningKey;

fn person(name: &str, n: u8) -> String {
    let key = SigningKey::from_bytes(&[n; 32]).verifying_key();
    format!("{name} {}\n", hex(key.as_bytes()))
}

/// `report.pdf ali ali` would need two signatures from one person: the line says something the
/// setup cannot mean, so the whole setup is refused, like every other broken title line.
#[test]
fn a_holder_named_twice_does_not_load() {
    let two = person("ali", 1) + &person("sara", 2);
    for titles in [
        "report.pdf ali ali",
        "report.pdf ali sara ali",
        "report.pdf sara ali sara",
        "x ali\nreport.pdf sara sara",
    ] {
        assert!(load(&two, titles).is_err(), "{titles:?}");
    }
    // The same people on different things, and every other spelling, still load.
    let t = load(&two, "report.pdf ali sara\nnotes ali\nplan sara ali").unwrap();
    assert_eq!(t.len(), 3);
}
