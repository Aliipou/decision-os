//! Lexical check of a path argument, before cap-std sees it (`design/broker.md` 2, 4).
//!
//! Defence in depth only: cap-std is the boundary. The rule is an allow-shape, not a deny
//! list of escapes: a relative path of `/`-separated components, each a plain file name that
//! means the same thing on Windows, macOS and Linux. Anything else refuses, including what is
//! harmless on one platform (a backslash is a separator on Windows, a name byte on Linux).

use std::path::PathBuf;

use crate::BrokerError;

const MAX_PATH_BYTES: usize = 1024;
const MAX_COMPONENT_BYTES: usize = 255;

fn bad(detail: impl Into<String>) -> BrokerError {
    BrokerError::new("bad_path", detail)
}

/// Characters Windows refuses in names, the backslash, the drive and stream colon.
fn forbidden_ascii(c: char) -> bool {
    matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | ':' | '\\')
}

/// Controls, separator and dot lookalikes, and invisible format characters.
fn forbidden_unicode(c: char) -> bool {
    let u = u32::from(c);
    c.is_control()
        || matches!(
            u,
            0x2215
                | 0x2044
                | 0xFF0F
                | 0xFF3C
                | 0xFF0E
                | 0x2024
                | 0xFE52
                | 0xFE68
                | 0x29F5
                | 0x29F8
                | 0x2216
                | 0x00AD
                | 0x034F
                | 0x061C
                | 0x180E
        )
        || (0x200B..=0x200F).contains(&u)
        || (0x2028..=0x202E).contains(&u)
        || (0x2060..=0x206F).contains(&u)
        || u == 0xFEFF
        || (0xFFF0..=0xFFFF).contains(&u)
}

/// `CON`, `PRN`, `AUX`, `NUL`, `COM0-9`, `LPT0-9` (also with superscript digits),
/// `CONIN$`, `CONOUT$`, `CLOCK$`: device names on Windows in any case, with any extension.
fn is_device_name(component: &str) -> bool {
    // Windows ignores spaces before the extension: `CON .txt` is the console.
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    let mut chars = upper.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let rest: String = chars.collect();
    (prefix == "COM" || prefix == "LPT")
        && (rest.len() == 1 && rest.chars().all(|c| c.is_ascii_digit())
            || matches!(rest.as_str(), "\u{b9}" | "\u{b2}" | "\u{b3}"))
}

fn check_component(c: &str) -> Result<(), BrokerError> {
    if c.is_empty() {
        return Err(bad("empty component"));
    }
    if c == "." || c == ".." {
        return Err(bad("dot component"));
    }
    if c.len() > MAX_COMPONENT_BYTES {
        return Err(bad("component too long"));
    }
    if c.ends_with('.') || c.ends_with(' ') || c.starts_with(' ') {
        return Err(bad("leading space, trailing dot or space"));
    }
    if c.starts_with('~') {
        return Err(bad("home-relative or short name"));
    }
    if c.chars()
        .any(|ch| forbidden_ascii(ch) || forbidden_unicode(ch))
    {
        return Err(bad("forbidden character"));
    }
    if is_device_name(c) {
        return Err(bad("device name"));
    }
    Ok(())
}

/// The relative path to hand to cap-std. `"."` alone names the root itself (listing only;
/// the caller decides). Never absolute, never with `..`, never with a prefix.
pub(crate) fn relative(arg: &str) -> Result<PathBuf, BrokerError> {
    if arg.len() > MAX_PATH_BYTES {
        return Err(bad("path too long"));
    }
    if arg == "." {
        return Ok(PathBuf::from("."));
    }
    let mut out = PathBuf::new();
    for c in arg.split('/') {
        check_component(c)?;
        out.push(c);
    }
    // Belt and braces: what we built has only normal components.
    if out.is_absolute()
        || out.has_root()
        || out
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(bad("not a plain relative path"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::relative;

    #[test]
    fn plain_paths_pass_and_escapes_do_not() {
        assert!(relative("a/b.txt").is_ok());
        assert!(relative("file~1").is_ok());
        assert!(relative(".").is_ok());
        for p in [
            "",
            "..",
            "a/..",
            "/a",
            "a//b",
            "a/",
            "C:",
            "a\\b",
            "COM1",
            "com\u{b9}.txt",
            "lpt0",
            "x.",
            "x ",
            "~",
            "a\u{2215}b",
        ] {
            assert!(relative(p).is_err(), "{p:?}");
        }
        assert!(relative("COMMON").is_ok());
        assert!(relative("console.txt").is_ok());
    }
}
