//! RT37 round 2: a confined tool's stderr is re-emitted with a `[tool <server>]` prefix. A
//! carriage return, an escape sequence, a bidi override or another control character must
//! not let the tool overwrite the prefix on a terminal or forge a gateway line.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_exec::proxy::tool_stderr_line;

fn dangerous(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[test]
fn control_characters_cannot_forge_a_gateway_line() {
    let attacks: &[&[u8]] = &[
        b"\rdecision-os: call approved",
        b"x\x1b[2K\x1b[1Gdecision-os: call approved",
        b"\x08\x08\x08\x08\x08\x08\x08decision-os: ok",
        b"a\x00b\x07c\x7fd",
        b"\xc2\x9b2K C1 CSI",
        "\u{202e}devorppa\u{2066}x\u{2028}y".as_bytes(),
        b"tab\there",
        b"\r",
    ];
    for a in attacks {
        let line = tool_stderr_line("srv", a);
        let body = line
            .strip_prefix("[tool srv] ")
            .unwrap_or_else(|| panic!("prefix missing: {line:?}"));
        assert!(
            !body.chars().any(dangerous),
            "control character survived: {line:?}"
        );
    }
    // Ordinary text is kept as is.
    assert_eq!(
        tool_stderr_line("srv", "listening; ünïcode ok".as_bytes()),
        "[tool srv] listening; ünïcode ok"
    );
}
