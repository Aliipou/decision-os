//! Text readings the self-protection check compares besides the literal value: percent
//! decoding (lenient on overlong UTF-8), Windows best-fit lookalikes, shell quote removal and
//! bounded brace expansion. Every reading only adds candidates, so a wrong extra reading can
//! cause a denial, never an allow.

use crate::budget;

/// Most strings one brace expansion may produce; more is refused by the caller.
pub(crate) const MAX_BRACE: usize = 256;
/// Most nested brace groups followed in one word.
const MAX_BRACE_DEPTH: usize = 32;

/// `%XX` decoded. An overlong UTF-8 form of an ASCII character (`%C0%AF` for `/`, `%E0%80%AE`
/// for `.`) is read as that character: strict decoders reject it, old lenient ones do not, and
/// the lenient reading is the one that can reach a protected path.
pub(crate) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut raw = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = |k: usize| {
            b.get(k)
                .and_then(|x| char::from(*x).to_digit(16))
                .and_then(|d| u8::try_from(d).ok())
        };
        match (c, hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                raw.push(h * 16 + l);
                i += 3;
            }
            _ => {
                raw.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&fold_overlong(&raw)).into_owned()
}

/// Overlong 2-, 3- and 4-byte encodings of ASCII replaced by the ASCII byte.
fn fold_overlong(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let n = match c {
            0xC0 | 0xC1 => 2,
            0xE0 => 3,
            0xF0 => 4,
            _ => 0,
        };
        let cont = b.get(i + 1..i + n.max(1)).unwrap_or_default();
        if n > 0 && cont.len() == n - 1 && cont.iter().all(|x| x & 0xC0 == 0x80) {
            let lead = u32::from(c) & (0x7F >> n);
            let v = cont
                .iter()
                .fold(lead, |acc, x| (acc << 6) | (u32::from(*x) & 0x3F));
            if let Ok(a) = u8::try_from(v)
                && a < 0x80
            {
                out.push(a);
                i += n;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// The ASCII a Windows "best fit" conversion to an ANSI code page would make of `s`, when it
/// differs: fullwidth forms (`／` `＼` `．` `Ａ`...), the division and set-minus slashes, the
/// fraction slash, the yen and won signs (backslash in code pages 932 and 949). A server that
/// opens files through an `...A` API sees separators and dots where the text has lookalikes.
pub(crate) fn best_fit(s: &str) -> Option<String> {
    let mut changed = false;
    let out: String = s
        .chars()
        .map(|c| {
            let m = match c {
                '\u{FF01}'..='\u{FF5E}' => char::from_u32(u32::from(c) - 0xFEE0),
                '\u{2215}' | '\u{2044}' | '\u{29F8}' | '\u{2571}' => Some('/'),
                '\u{2216}' | '\u{29F5}' | '\u{29F9}' | '\u{FE68}' | '\u{A5}' | '\u{20A9}' => {
                    Some('\\')
                }
                '\u{2024}' | '\u{FE52}' => Some('.'),
                _ => None,
            };
            match m {
                Some(a) => {
                    changed = true;
                    a
                }
                None => c,
            }
        })
        .collect();
    changed.then_some(out)
}

/// Words of shell text after quote removal, in two readings: POSIX `sh` (single and double
/// quotes, backslash escapes, `$'...'`) and Windows `cmd` (`^` escapes, `"` toggles). Words
/// are also split at `=` (`--file=x`).
pub(crate) fn shell_words(s: &str) -> Vec<String> {
    let mut words = posix_words(s);
    for w in cmd_words(s) {
        if !words.contains(&w) {
            words.push(w);
        }
    }
    let mut parts = Vec::new();
    for w in &words {
        if w.contains('=') {
            for p in w.split('=') {
                if !p.is_empty() && !words.contains(&p.to_owned()) && !parts.contains(&p.to_owned())
                {
                    parts.push(p.to_owned());
                }
            }
        }
    }
    words.extend(parts);
    words
}

fn is_break(c: char) -> bool {
    c.is_whitespace() || ";|&()<>`".contains(c)
}

fn posix_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                quoted = true;
                for d in it.by_ref() {
                    if d == '\'' {
                        break;
                    }
                    cur.push(d);
                }
            }
            '$' if it.peek() == Some(&'\'') => {
                it.next();
                quoted = true;
                ansi_c(&mut it, &mut cur);
            }
            '"' => {
                quoted = true;
                while let Some(d) = it.next() {
                    match d {
                        '"' => break,
                        '\\' => match it.peek() {
                            Some('"' | '\\' | '$' | '`') => {
                                if let Some(e) = it.next() {
                                    cur.push(e);
                                }
                            }
                            Some('\n') => {
                                it.next();
                            }
                            _ => cur.push('\\'),
                        },
                        _ => cur.push(d),
                    }
                }
            }
            '\\' => {
                quoted = true;
                if let Some(d) = it.next()
                    && d != '\n'
                {
                    cur.push(d);
                }
            }
            c if is_break(c) => {
                if quoted || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                quoted = false;
            }
            _ => cur.push(c),
        }
    }
    if quoted || !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Words of shell text as written (quotes and escapes kept), split where [`posix_words`]
/// splits: the input to bash's brace expansion, which runs before quote removal.
pub(crate) fn posix_raw_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                cur.push(c);
                for d in it.by_ref() {
                    cur.push(d);
                    if d == '\'' {
                        break;
                    }
                }
            }
            '$' if it.peek() == Some(&'\'') => {
                cur.push(c);
                if let Some(q) = it.next() {
                    cur.push(q);
                }
                while let Some(d) = it.next() {
                    cur.push(d);
                    match d {
                        '\'' => break,
                        '\\' => {
                            if let Some(e) = it.next() {
                                cur.push(e);
                            }
                        }
                        _ => {}
                    }
                }
            }
            '"' => {
                cur.push(c);
                while let Some(d) = it.next() {
                    cur.push(d);
                    match d {
                        '"' => break,
                        '\\' => {
                            if let Some(e) = it.next() {
                                cur.push(e);
                            }
                        }
                        _ => {}
                    }
                }
            }
            '\\' => {
                cur.push(c);
                if let Some(d) = it.next() {
                    cur.push(d);
                }
            }
            c if is_break(c) => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// The body of `$'...'` (after the opening quote): `\xHH`, octal `\NNN`, `\uHHHH` and the
/// single-letter escapes.
fn ansi_c(it: &mut std::iter::Peekable<std::str::Chars<'_>>, cur: &mut String) {
    while let Some(d) = it.next() {
        match d {
            '\'' => return,
            '\\' => {
                let Some(e) = it.next() else { return };
                let mut digits = |radix: u32, max: usize, first: Option<char>| {
                    let mut v = 0u32;
                    let mut n = 0;
                    if let Some(f) = first.and_then(|f| f.to_digit(radix)) {
                        v = f;
                        n = 1;
                    }
                    while n < max {
                        match it.peek().and_then(|x| x.to_digit(radix)) {
                            Some(x) => {
                                v = v * radix + x;
                                n += 1;
                                it.next();
                            }
                            None => break,
                        }
                    }
                    char::from_u32(v)
                };
                let ch = match e {
                    'x' => digits(16, 2, None),
                    'u' => digits(16, 4, None),
                    'U' => digits(16, 8, None),
                    '0'..='7' => digits(8, 3, Some(e)),
                    'n' => Some('\n'),
                    't' => Some('\t'),
                    'r' => Some('\r'),
                    other => Some(other),
                };
                if let Some(c) = ch {
                    cur.push(c);
                }
            }
            _ => cur.push(d),
        }
    }
}

fn cmd_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            '^' if !in_q => {
                if let Some(d) = it.next() {
                    cur.push(d);
                }
            }
            '"' => in_q = !in_q,
            c if !in_q && (c.is_whitespace() || "&|()<>".contains(c)) => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Brace expansion as `bash` (and glob libraries such as minimatch) does it: `a{b,c}d` and
/// sequences `{a..e}`, `{1..9..2}`, nested. Text without an expandable group is returned as
/// is. `Err` (the caller denies the word: it cannot be checked) when the expansion would visit more than
/// [`MAX_BRACE_NODES`] strings or scan more than [`MAX_BRACE_WORK`] characters, counted
/// before duplicates are dropped (`{a,a}{a,a}...` is one string but 2^n nodes), when it
/// produces more than [`MAX_BRACE`] strings, when a sequence is out of range, or when the
/// call's work budget is spent.
///
/// A value with a backslash is expanded in two readings and both are returned: braces and
/// commas as written, and with `\{` `\}` `\,` read as literals (bash, minimatch and the
/// `brace-expansion` library do not let an escaped brace open, close or split a group). On
/// Windows the backslash is also a separator, so neither reading alone is safe.
pub(crate) fn brace_expand(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut work = Work::default();
    expand_into(s, &mut out, 0, &mut work, Mode::Plain, 0)?;
    if s.contains('\\') {
        expand_into(s, &mut out, 0, &mut work, Mode::Escapes, 0)?;
    }
    Ok(out)
}

/// Brace expansion of a raw shell word (quotes still in it) as bash does it, before quote
/// removal: a quoted or backslash-escaped `{`, `}` or `,` is literal and does not open, close
/// or split a group. The results still carry their quotes; the caller removes them
/// ([`dequote`]). Same limits and `Err` as [`brace_expand`].
pub(crate) fn brace_expand_shell(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut work = Work::default();
    expand_into(raw, &mut out, 0, &mut work, Mode::Shell, 0)?;
    Ok(out)
}

/// Which characters are quoted (cannot be brace syntax).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Every `{` `}` `,` is syntax.
    Plain,
    /// The character after a backslash is literal.
    Escapes,
    /// POSIX shell quoting: `'...'`, `"..."`, `$'...'` and backslash.
    Shell,
}

/// `true` at the byte offset of every character that is quoted or escaped in `mode`.
fn literal_mask(s: &str, mode: Mode) -> Vec<bool> {
    let mut m = vec![false; s.len() + 1];
    if mode == Mode::Plain {
        return m;
    }
    let mut set = |i: usize| {
        if let Some(x) = m.get_mut(i) {
            *x = true;
        }
    };
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match c {
            '\\' => {
                set(i);
                if let Some((j, _)) = it.next() {
                    set(j);
                }
            }
            _ if mode == Mode::Escapes => {}
            '\'' => {
                set(i);
                for (j, d) in it.by_ref() {
                    set(j);
                    if d == '\'' {
                        break;
                    }
                }
            }
            '$' if it.peek().is_some_and(|(_, d)| *d == '\'') => {
                set(i);
                if let Some((j, _)) = it.next() {
                    set(j);
                }
                while let Some((j, d)) = it.next() {
                    set(j);
                    match d {
                        '\'' => break,
                        '\\' => {
                            if let Some((k, _)) = it.next() {
                                set(k);
                            }
                        }
                        _ => {}
                    }
                }
            }
            '"' => {
                set(i);
                while let Some((j, d)) = it.next() {
                    set(j);
                    match d {
                        '"' => break,
                        '\\' => {
                            if let Some((k, _)) = it.next() {
                                set(k);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    m
}

/// A raw shell word (as [`posix_raw_words`] gives it) with its quotes removed, in the POSIX
/// `sh` reading.
pub(crate) fn dequote(raw: &str) -> String {
    posix_words(raw).concat()
}

/// Most strings visited (before dedup) while expanding one word.
pub(crate) const MAX_BRACE_NODES: usize = 4096;
/// Most characters scanned or built while expanding one word.
pub(crate) const MAX_BRACE_WORK: usize = 1 << 22;

#[derive(Default)]
struct Work {
    nodes: usize,
    chars: usize,
}

impl Work {
    fn node(&mut self, chars: usize) -> Result<(), String> {
        self.nodes += 1;
        self.scan(chars)?;
        if self.nodes > MAX_BRACE_NODES {
            return Err(format!("brace expansion over {MAX_BRACE_NODES} steps"));
        }
        Ok(())
    }

    fn scan(&mut self, chars: usize) -> Result<(), String> {
        self.chars = self.chars.saturating_add(chars);
        if self.chars > MAX_BRACE_WORK {
            return Err("brace expansion too large to check".into());
        }
        if !budget::spend_len(chars) {
            return Err("the check's work budget is spent".into());
        }
        Ok(())
    }
}

fn expand_into(
    s: &str,
    out: &mut Vec<String>,
    depth: usize,
    work: &mut Work,
    mode: Mode,
    from: usize,
) -> Result<(), String> {
    if depth > MAX_BRACE_DEPTH {
        return Err("brace expansion nested too deeply".into());
    }
    work.node(s.len())?;
    match first_group(s, from, work, mode)? {
        None => {
            if !out.iter().any(|o| o == s) {
                if out.len() >= MAX_BRACE {
                    return Err(format!("brace expansion over {MAX_BRACE} names"));
                }
                out.push(s.to_owned());
            }
            Ok(())
        }
        Some(Group {
            pre,
            alts,
            post,
            keep_after,
        }) => {
            // An invalid sequence is also kept as written; later groups still expand.
            if let Some(k) = keep_after {
                expand_into(s, out, depth + 1, work, mode, k)?;
            }
            for a in alts {
                expand_into(&format!("{pre}{a}{post}"), out, depth + 1, work, mode, from)?;
            }
            Ok(())
        }
    }
}

struct Group<'a> {
    pre: &'a str,
    alts: Vec<String>,
    post: &'a str,
    /// `Some(offset after the group)` when the group is also read as written.
    keep_after: Option<usize>,
}

/// The first `{...}` that expands: a top-level comma list or a sequence. A `{` `}` or `,`
/// that is quoted or escaped in `mode` is an ordinary character.
///
/// Groups starting before `from` are not considered (they were kept as written). A body
/// shaped like a sequence that is not a valid one (`{state..state..0}`: bash 5.3 leaves it
/// literal) is kept as written and is also read as each of its end points, when both are
/// non-empty and have no whitespace (and a step, if any, is an integer): an extra reading for
/// an expander that is more lenient than bash. It can only add candidates.
fn first_group<'a>(
    s: &'a str,
    from: usize,
    work: &mut Work,
    mode: Mode,
) -> Result<Option<Group<'a>>, String> {
    let lit = literal_mask(s, mode);
    work.scan(s.len())?;
    let quoted = |k: usize| lit.get(k).copied().unwrap_or(false);
    for (i, _) in s.match_indices('{') {
        if i < from || quoted(i) {
            continue;
        }
        let body_start = i + 1;
        let mut depth = 0usize;
        let mut commas = Vec::new();
        let mut close = None;
        let mut scanned = 0usize;
        for (k, c) in s.get(body_start..).unwrap_or_default().char_indices() {
            scanned = k;
            if quoted(body_start + k) {
                continue;
            }
            match c {
                '{' => depth += 1,
                '}' if depth == 0 => {
                    close = Some(body_start + k);
                    break;
                }
                '}' => depth -= 1,
                ',' if depth == 0 => commas.push(body_start + k),
                _ => {}
            }
        }
        work.scan(scanned + 1)?;
        let Some(j) = close else { continue };
        let body = s.get(body_start..j).unwrap_or_default();
        let mut keep_after = None;
        let alts = if commas.is_empty() {
            match sequence(body)? {
                Some(v) => v,
                None => match loose_endpoints(body) {
                    Some(v) => {
                        keep_after = Some(j + 1);
                        v
                    }
                    None => continue,
                },
            }
        } else {
            let mut v = Vec::new();
            let mut from = body_start;
            for c in commas.iter().copied().chain(std::iter::once(j)) {
                v.push(s.get(from..c).unwrap_or_default().to_owned());
                from = c + 1;
            }
            v
        };
        return Ok(Some(Group {
            pre: s.get(..i).unwrap_or_default(),
            alts,
            post: s.get(j + 1..).unwrap_or_default(),
            keep_after,
        }));
    }
    Ok(None)
}

/// The end points of a body shaped like a sequence that [`sequence`] rejected (`a..b` or
/// `a..b..n` with words for end points), see [`first_group`].
fn loose_endpoints(body: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = body.split("..").collect();
    let (a, b) = match parts.as_slice() {
        [a, b] => (*a, *b),
        [a, b, st] if int_like(st) => (*a, *b),
        _ => return None,
    };
    let word = |x: &str| !x.is_empty() && !x.contains(char::is_whitespace);
    (word(a) && word(b)).then(|| {
        if a == b {
            vec![a.to_owned()]
        } else {
            vec![a.to_owned(), b.to_owned()]
        }
    })
}

/// An optional sign then digits.
fn int_like(s: &str) -> bool {
    let d = s.strip_prefix(['-', '+']).unwrap_or(s);
    !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
}

/// The zero-padding width bash takes from a sequence end point: its length when it starts
/// with `0` or `-0` and has more digits (`{01..10}` is `01 02 ... 10`), else 0.
fn zero_width(s: &str) -> usize {
    let zero = (s.len() > 1 && s.starts_with('0')) || (s.len() > 2 && s.starts_with("-0"));
    if zero { s.len() } else { 0 }
}

/// `a..e`, `1..10`, `1..10..3` (bash sequence expressions), in checked arithmetic, with
/// bash's zero padding (`{01..03}`, `{-01..1}`). `Err` (the word cannot be checked) for a
/// number or step out of range or more than [`MAX_BRACE`] names.
fn sequence(body: &str) -> Result<Option<Vec<String>>, String> {
    let range = || Err::<Option<Vec<String>>, String>("brace sequence out of range".into());
    let parts: Vec<&str> = body.split("..").collect();
    let (a, b, step) = match parts.as_slice() {
        [a, b] => (*a, *b, 1i64),
        [a, b, st] if int_like(st) => match st.parse::<i64>().ok().and_then(i64::checked_abs) {
            // bash 5.3 takes a zero step (`0`, `-0`, `+00`) as 1.
            Some(0) => (*a, *b, 1),
            Some(v) => (*a, *b, v),
            None => return range(),
        },
        _ => return Ok(None),
    };
    let too_many = || Err(format!("brace sequence over {MAX_BRACE} names"));
    if int_like(a) && int_like(b) {
        let (Ok(x), Ok(y)) = (a.parse::<i64>(), b.parse::<i64>()) else {
            return range();
        };
        let n = (x.abs_diff(y) / step.unsigned_abs()).saturating_add(1);
        if n > MAX_BRACE as u64 {
            return too_many();
        }
        let dir = if y >= x { step } else { -step };
        let width = zero_width(a).max(zero_width(b));
        let mut v = Vec::new();
        let mut cur = x;
        for k in 0..n {
            v.push(format!("{cur:0width$}"));
            if k + 1 < n {
                let Some(next) = cur.checked_add(dir) else {
                    return range();
                };
                cur = next;
            }
        }
        return Ok(Some(v));
    }
    let (mut ca, mut cb) = (a.chars(), b.chars());
    if let (Some(x), None, Some(y), None) = (ca.next(), ca.next(), cb.next(), cb.next())
        && x.is_ascii()
        && y.is_ascii()
    {
        let (x, y) = (u32::from(x), u32::from(y));
        let st = u32::try_from(step).unwrap_or(u32::MAX);
        let n = x.abs_diff(y) / st + 1;
        if n as usize > MAX_BRACE {
            return too_many();
        }
        let v = (0..n)
            .filter_map(|k| {
                let off = k.checked_mul(st)?;
                char::from_u32(if y >= x { x + off } else { x.checked_sub(off)? })
            })
            .map(String::from)
            .collect();
        return Ok(Some(v));
    }
    Ok(None)
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn braces() {
        assert_eq!(brace_expand("a{b,c}d").unwrap(), ["abd", "acd"]);
        assert_eq!(brace_expand(".{d,x}{1,2}").unwrap().len(), 4);
        assert_eq!(brace_expand("x{a..c}").unwrap(), ["xa", "xb", "xc"]);
        assert_eq!(brace_expand("{1..5..2}").unwrap(), ["1", "3", "5"]);
        assert_eq!(brace_expand("a{b{c,d},e}").unwrap(), ["abc", "abd", "ae"]);
        assert_eq!(brace_expand("{x}").unwrap(), ["{x}"]);
        assert_eq!(brace_expand("fn() {}").unwrap(), ["fn() {}"]);
        assert!(brace_expand("{1..100000}").is_err());
        assert!(brace_expand(&"{a,a}".repeat(26)).is_err());
        assert!(brace_expand("{9223372036854775806..9223372036854775807}").is_ok());
        assert!(brace_expand("{1..2..-9223372036854775808}").is_err());
        assert!(brace_expand("{1..99999999999999999999}").is_err());
        assert!(brace_expand("{-9223372036854775808..-9223372036854775807}").is_ok());
        assert!(brace_expand("{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}").is_err());
    }

    /// bash pads a sequence with zeros when an end point is written with a leading zero.
    #[test]
    fn zero_padded_sequences() {
        assert_eq!(brace_expand("{01..03}").unwrap(), ["01", "02", "03"]);
        assert_eq!(brace_expand("{1..010..4}").unwrap(), ["001", "005", "009"]);
        assert_eq!(brace_expand("{-01..1}").unwrap(), ["-01", "000", "001"]);
        assert_eq!(brace_expand("{08..10}").unwrap(), ["08", "09", "10"]);
        assert_eq!(brace_expand("{0..2}").unwrap(), ["0", "1", "2"]);
        assert_eq!(brace_expand("{3..1}").unwrap(), ["3", "2", "1"]);
    }

    /// bash 5.3: a zero step is 1 (`{o..o..0}` is `o`, `{1..3..-0}` is `1 2 3`).
    #[test]
    fn zero_step_is_one() {
        assert_eq!(brace_expand("x{o..o..0}y").unwrap(), ["xoy"]);
        assert_eq!(brace_expand("{1..3..-0}").unwrap(), ["1", "2", "3"]);
        assert_eq!(brace_expand("{a..c..+00}").unwrap(), ["a", "b", "c"]);
        // Not a bash sequence: kept as written, and also read as each end point.
        assert_eq!(
            brace_expand("/d/{st..st..0}/p").unwrap(),
            ["/d/{st..st..0}/p", "/d/st/p"]
        );
        assert_eq!(
            brace_expand("{ab..cd}{1,2}").unwrap(),
            ["{ab..cd}1", "{ab..cd}2", "ab1", "ab2", "cd1", "cd2"]
        );
        assert_eq!(brace_expand("x{..y}").unwrap(), ["x{..y}"]);
    }

    /// Quoted or escaped braces and commas are literal; expansion runs on the raw word.
    #[test]
    fn quoted_braces_are_literal() {
        let x = |w: &str| {
            brace_expand_shell(w)
                .unwrap()
                .iter()
                .map(|r| dequote(r))
                .collect::<Vec<_>>()
        };
        assert_eq!(x(r"/d/{s,\}x}/p"), ["/d/s/p", "/d/}x/p"]);
        assert_eq!(x(r#"/d/{s,"}"x}/p"#), ["/d/s/p", "/d/}x/p"]);
        assert_eq!(x(r"/d/{s,'}'x}/p"), ["/d/s/p", "/d/}x/p"]);
        assert_eq!(x(r"/d/{s,\{x}/p"), ["/d/s/p", "/d/{x/p"]);
        assert_eq!(x(r"/d/{s\,t}/p"), ["/d/{s,t}/p"]);
        assert_eq!(x("'{a,b}'"), ["{a,b}"]);
        assert_eq!(x("$'{a,b}'"), ["{a,b}"]);
        assert_eq!(
            posix_raw_words(r#"cat "a b"{x,y} 'c'\ d"#),
            ["cat", r#""a b"{x,y}"#, r"'c'\ d"]
        );
        let v = brace_expand(r"/d/{s,\}x}/p").unwrap();
        assert!(v.contains(&"/d/s/p".to_owned()), "{v:?}");
        assert!(v.contains(&r"/d/\}x/p".to_owned()), "{v:?}");
        let v = brace_expand(r"/d/{s,\{x}/p").unwrap();
        assert!(v.contains(&"/d/s/p".to_owned()), "{v:?}");
    }

    #[test]
    fn quotes() {
        let w = shell_words("cat /h/.decisi''on-os/p \"a b\"\\x $'\\x2e'd");
        assert!(w.contains(&"/h/.decision-os/p".to_owned()), "{w:?}");
        assert!(w.contains(&"a bx".to_owned()), "{w:?}");
        assert!(w.contains(&".d".to_owned()), "{w:?}");
        let w = shell_words("type C:\\x\\.deci^sion-os\\p --f=\"C:\\y\"");
        assert!(w.contains(&"C:\\x\\.decision-os\\p".to_owned()), "{w:?}");
        assert!(w.contains(&"C:\\y".to_owned()), "{w:?}");
    }

    #[test]
    fn decoding() {
        assert_eq!(percent_decode("a%C0%AFb"), "a/b");
        assert_eq!(percent_decode("%E0%80%AE"), ".");
        assert_eq!(percent_decode("%F0%80%80%AF"), "/");
        assert_eq!(percent_decode("%2e%41"), ".A");
        assert_eq!(
            best_fit("a\u{FF0F}b\u{FF3C}c\u{2215}\u{FF0E}"),
            Some("a/b\\c/.".into())
        );
        assert_eq!(best_fit("plain"), None);
    }
}
