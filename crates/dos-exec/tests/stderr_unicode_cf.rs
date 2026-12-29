//! RT37b-5 fix, checked against an independent Unicode database: every code point that the
//! runner's Python `unicodedata` puts in a category that must never reach the gateway's
//! terminal unescaped (Cc, Cf, Zl, Zp, Zs other than U+0020, Co) is escaped by the stderr
//! sanitiser. CI writes the list (`DOS_UCD_ESCAPE`, one hex code point per line) in the
//! os-boundary job. Without it the test checks a fixed sample, so it never passes vacuously.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_exec::proxy::{shown_as_is, tool_stderr_line};

const SAMPLE: &[u32] = &[
    0x00, 0x09, 0x0a, 0x0d, 0x1b, 0x7f, 0x85, 0x9b, 0xa0, 0xad, 0x061c, 0x070f, 0x180e, 0x200b,
    0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0x206f, 0x3000,
    0xfeff, 0xfff9, 0xe000, 0x110bd, 0x13430, 0x1d173, 0xe0001, 0xe0020, 0xe0041, 0xe007f, 0xf0000,
    0x10fffd,
];

#[test]
fn every_dangerous_code_point_is_escaped() {
    let list: Vec<u32> = match std::env::var("DOS_UCD_ESCAPE") {
        Ok(path) => std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{path}: {e}"))
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| u32::from_str_radix(l.trim(), 16).unwrap())
            .collect(),
        Err(_) => SAMPLE.to_vec(),
    };
    assert!(list.len() >= SAMPLE.len(), "list too short: {}", list.len());
    let mut leaked = Vec::new();
    for cp in &list {
        let Some(c) = char::from_u32(*cp) else {
            continue;
        };
        if shown_as_is(c) {
            leaked.push(format!("U+{cp:04X}"));
        }
        let line = tool_stderr_line("s", c.to_string().as_bytes());
        assert!(!line.contains(c), "U+{cp:04X} survived: {line:?}");
    }
    eprintln!("checked {} code points", list.len());
    assert!(leaked.is_empty(), "shown unescaped: {leaked:?}");
}

#[test]
fn ordinary_text_is_kept() {
    for s in [
        "listening on stdio",
        "ünïcode ok",
        "日本語",
        "emoji 🙂",
        "a\u{301}",
    ] {
        assert_eq!(tool_stderr_line("s", s.as_bytes()), format!("[tool s] {s}"));
    }
}
