//! RT37b-2 fix, unit level (any OS): the stderr relay keeps at most
//! `MAX_TOOL_STDERR_LINE` bytes of a line, counts the rest as dropped, and still splits lines.
//! The privileged end-to-end check (gateway RSS under 128 MiB of newline-free stderr) is
//! tests/rt37b_stderr_unbounded_line.rs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_exec::proxy::{MAX_TOOL_STDERR_LINE, relay_tool_lines};
use std::io::Read;

#[test]
fn a_128_mib_line_without_newline_is_truncated() {
    let total: u64 = 128 * 1024 * 1024;
    let r = std::io::repeat(b'A').take(total);
    let mut seen = Vec::new();
    relay_tool_lines(r, |line, dropped| seen.push((line.len(), dropped)));
    assert_eq!(
        seen,
        vec![(MAX_TOOL_STDERR_LINE, total - MAX_TOOL_STDERR_LINE as u64)]
    );
}

#[test]
fn lines_are_split_and_the_cap_resets_per_line() {
    let long = vec![b'x'; MAX_TOOL_STDERR_LINE + 10];
    let mut input = b"one\ntwo\n".to_vec();
    input.extend_from_slice(&long);
    input.extend_from_slice(b"\nlast");
    let mut seen: Vec<(Vec<u8>, u64)> = Vec::new();
    relay_tool_lines(input.as_slice(), |line, dropped| {
        seen.push((line.to_vec(), dropped));
    });
    let expect: Vec<(Vec<u8>, u64)> = vec![
        (b"one".to_vec(), 0),
        (b"two".to_vec(), 0),
        (vec![b'x'; MAX_TOOL_STDERR_LINE], 10),
        (b"last".to_vec(), 0),
    ];
    let shape: Vec<(usize, u64)> = seen.iter().map(|(l, d)| (l.len(), *d)).collect();
    assert!(seen == expect, "split or cap wrong: {shape:?}");
}

#[test]
fn empty_input_emits_nothing() {
    let mut n = 0;
    relay_tool_lines(b"".as_slice(), |_, _| n += 1);
    assert_eq!(n, 0);
}
