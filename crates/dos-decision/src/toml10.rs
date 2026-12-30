//! TOML 1.0 pre-validation (RT-DEC-01, approved in ESCALATION.md E11).
//!
//! The oracle parses policy files with Python `tomllib` (TOML 1.0). `toml_edit` 0.25 parses
//! TOML 1.1 and cannot be told to stop. This pass scans the text once and rejects the 1.1-only
//! syntax so Rust accepts exactly the 1.0 documents: the `\x` and `\e` string escapes, newlines
//! and trailing commas inside inline tables, times without seconds, and non-ASCII bare keys.
//! It only ever rejects; everything else is left to the real parser.

use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq)]
enum Str {
    Basic,
    Literal,
    MultiBasic,
    MultiLiteral,
}

/// `Err(message)` when `text` uses syntax that TOML 1.0 does not have.
pub fn check(text: &str) -> Result<(), &'static str> {
    let b = text.as_bytes();
    let at = |i: usize| b.get(i).copied();
    let mut i = 0usize;
    // Open `{` (true) and `[` (false), innermost last.
    let mut stack: Vec<bool> = Vec::new();
    let mut in_str: Option<Str> = None;
    let mut in_comment = false;
    while let Some(c) = at(i) {
        if in_comment {
            if c == b'\n' {
                in_comment = false;
                continue; // handle the newline in normal state
            }
            i += 1;
            continue;
        }
        if let Some(kind) = in_str {
            let multi = matches!(kind, Str::MultiBasic | Str::MultiLiteral);
            let basic = matches!(kind, Str::Basic | Str::MultiBasic);
            if basic && c == b'\\' {
                if matches!(at(i + 1), Some(b'x' | b'e')) {
                    return Err("TOML 1.1 string escape is not valid in TOML 1.0");
                }
                i += 2;
                continue;
            }
            let q = if basic { b'"' } else { b'\'' };
            if c == q {
                if multi {
                    if at(i + 1) == Some(q) && at(i + 2) == Some(q) {
                        // Up to two extra quotes may directly precede the closing three.
                        let mut end = i + 3;
                        while at(end) == Some(q) && end < i + 5 {
                            end += 1;
                        }
                        in_str = None;
                        i = end;
                        continue;
                    }
                } else {
                    in_str = None;
                }
            } else if !multi && c == b'\n' {
                in_str = None; // unterminated: the real parser reports it
            }
            i += 1;
            continue;
        }
        match c {
            b'#' => in_comment = true,
            b'"' | b'\'' => {
                let triple = at(i + 1) == Some(c) && at(i + 2) == Some(c);
                in_str = Some(match (c == b'"', triple) {
                    (true, true) => Str::MultiBasic,
                    (true, false) => Str::Basic,
                    (false, true) => Str::MultiLiteral,
                    (false, false) => Str::Literal,
                });
                if triple {
                    i += 2;
                }
            }
            b'{' => stack.push(true),
            b'[' => stack.push(false),
            b']' | b'}' => {
                stack.pop();
            }
            b'\n' if stack.last() == Some(&true) => {
                return Err("TOML 1.1 newline inside an inline table");
            }
            b',' if stack.last() == Some(&true) => {
                let mut j = i + 1;
                while matches!(at(j), Some(b' ' | b'\t')) {
                    j += 1;
                }
                if at(j) == Some(b'}') {
                    return Err("TOML 1.1 trailing comma in an inline table");
                }
            }
            b':' => {
                let d = |k: Option<usize>| k.and_then(at).is_some_and(|x| x.is_ascii_digit());
                let before = |n: usize| i.checked_sub(n);
                let sec_or_off = before(3)
                    .and_then(at)
                    .is_some_and(|x| matches!(x, b':' | b'+' | b'-'));
                if d(before(2))
                    && d(before(1))
                    && d(Some(i + 1))
                    && d(Some(i + 2))
                    && at(i + 3) != Some(b':')
                    && !sec_or_off
                {
                    return Err("TOML 1.1 time without seconds");
                }
            }
            x if x >= 0x80 => return Err("non-ASCII bare key or value is not valid in TOML 1.0"),
            _ => {}
        }
        i += 1;
    }
    Ok(())
}
