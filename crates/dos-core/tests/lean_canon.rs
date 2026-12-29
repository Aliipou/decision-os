//! The canonical encoder against its Lean model (`formal/canon/Canon.lean`).
//!
//! `Canon.jcs_eq_iff` says: equal bytes exactly when the values are equal up to member order.
//! That is a theorem about `Canon.escC` and `Canon.jcs`. These tests tie the shipped code to
//! those definitions:
//! - escaping: EVERY Unicode scalar value (the whole domain, not a sample);
//! - whole values: 6000 values computed by the Lean definitions, members in random order.
//!
//! The tables come from `verif/closed-refine/gen.sh`; `gen.sh --check` fails if they are stale.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_core::canon::{CanonError, Value, canonicalize, to_jcs};
use std::collections::HashMap;

fn text(cps: &str) -> String {
    cps.split_whitespace()
        .map(|h| char::from_u32(u32::from_str_radix(h, 16).unwrap()).unwrap())
        .collect()
}

fn noncharacter(u: u32) -> bool {
    (0xFDD0..=0xFDEF).contains(&u) || (u & 0xFFFE) == 0xFFFE
}

#[test]
fn escaping_equals_the_model_on_every_character() {
    let table: HashMap<char, String> = include_str!("lean/escape.tsv")
        .lines()
        .map(|l| {
            let (c, e) = l.split_once('\t').unwrap();
            (text(c).chars().next().unwrap(), text(e))
        })
        .collect();
    assert_eq!(table.len(), 34, "32 controls, the quote and the backslash");
    let (mut checked, mut refused) = (0u32, 0u32);
    for c in (0..=0x0010_FFFF).filter_map(char::from_u32) {
        let got = to_jcs(&Value::String(c.to_string()));
        if noncharacter(u32::from(c)) {
            assert_eq!(got, Err(CanonError::Noncharacter));
            refused += 1;
            continue;
        }
        // `Canon.escC_plain`: every other character stands for itself
        let body = table.get(&c).cloned().unwrap_or_else(|| c.to_string());
        assert_eq!(got.unwrap(), format!("\"{body}\"").into_bytes(), "{c:?}");
        checked += 1;
    }
    assert_eq!((checked, refused), (1_111_998, 66));
}

#[test]
fn values_equal_the_model() {
    let (mut ok, mut dup, mut reordered) = (0, 0, 0);
    for (i, line) in include_str!("lean/jcs.tsv").lines().enumerate() {
        let mut f = line.split('\t');
        let (kind, given, want) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
        let (given, want) = (text(given), text(want));
        let got = canonicalize(given.as_bytes());
        if kind == "dup" {
            // `Canon.without_distinct`: with a repeated name the bytes would depend on order
            assert_eq!(got, Err(CanonError::DuplicateKey), "row {i}: {given}");
            dup += 1;
            continue;
        }
        assert_eq!(got.unwrap(), want.as_bytes(), "row {i}: {given}");
        // `Canon.jcs_norm`: canonical text is a fixed point
        assert_eq!(canonicalize(want.as_bytes()).unwrap(), want.as_bytes());
        reordered += usize::from(given != want);
        ok += 1;
    }
    assert_eq!(ok + dup, 6000);
    assert!(dup > 100 && reordered > 500, "{dup} {reordered}");
}
