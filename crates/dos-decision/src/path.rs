//! `policy.normalize_path`: `expanduser`, `expandvars`, `normpath`, `normcase` as
//! Python's `ntpath` and `posixpath` do them. The environment is a parameter.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Which `os.path` flavour the oracle would run (`os.name`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    Posix,
    Nt,
}

/// What `normalize_path` reads from the process: environment variables and `os.name`.
pub trait PathEnv {
    fn var(&self, name: &str) -> Option<String>;
    fn flavor(&self) -> Flavor;
}

/// A fixed environment, for tests, vectors and callers that snapshot the process.
#[derive(Clone, Debug)]
pub struct FixedEnv {
    pub flavor: Flavor,
    pub vars: Vec<(String, String)>,
}

impl PathEnv for FixedEnv {
    fn var(&self, name: &str) -> Option<String> {
        // Windows environment names are case-insensitive (os.environ upper-cases keys).
        let nt = self.flavor == Flavor::Nt;
        self.vars
            .iter()
            .rev()
            .find(|(k, _)| {
                if nt {
                    k.eq_ignore_ascii_case(name)
                } else {
                    k == name
                }
            })
            .map(|(_, v)| v.clone())
    }
    fn flavor(&self) -> Flavor {
        self.flavor
    }
}

fn chars(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn sub(v: &[char], a: usize, b: usize) -> String {
    v.get(a..b.min(v.len()))
        .map(|x| x.iter().collect())
        .unwrap_or_default()
}

// ------------------------------------------------------------------ posixpath

fn posix_expanduser(path: &str, env: &dyn PathEnv) -> String {
    if !path.starts_with('~') {
        return path.to_string();
    }
    let i = path
        .get(1..)
        .and_then(|r| r.find('/'))
        .map(|x| x + 1)
        .unwrap_or(path.len());
    if i != 1 {
        // ~user needs the password database; the Rust port does no I/O here.
        return path.to_string();
    }
    let Some(home) = env.var("HOME") else {
        return path.to_string();
    };
    let home = home.trim_end_matches('/');
    let out = alloc::format!("{home}{}", path.get(i..).unwrap_or(""));
    if out.is_empty() { "/".into() } else { out }
}

fn is_word_ascii(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn posix_expandvars(path: &str, env: &dyn PathEnv) -> String {
    if !path.contains('$') {
        return path.to_string();
    }
    // One pass over the original text. Python's expandvars never rescans an inserted value
    // and resumes searching after the match, so the result is the original with each
    // match replaced (or kept when the variable is unset). Copying the tail on every
    // substitution made this quadratic (red team RT-DEC-02b).
    let p = chars(path);
    let mut out: Vec<char> = Vec::with_capacity(p.len());
    let mut copied = 0usize; // p[..copied] is already in `out`
    let mut s = 0usize;
    // Once a `${` finds no closing brace, no later `${` can find one either.
    let mut no_close = false;
    while s < p.len() {
        if p.get(s) != Some(&'$') {
            s += 1;
            continue;
        }
        let e = s + 1;
        // (end of match, variable name)
        let mut found: Option<(usize, String)> = None;
        if p.get(e) == Some(&'{') {
            if !no_close {
                let mut f = e + 1;
                while p.get(f).is_some_and(|c| *c != '}') {
                    f += 1;
                }
                if p.get(f) == Some(&'}') {
                    found = Some((f + 1, sub(&p, e + 1, f)));
                } else {
                    no_close = true;
                }
            }
        } else {
            let mut f = e;
            while p.get(f).is_some_and(|c| is_word_ascii(*c)) {
                f += 1;
            }
            if f > e {
                found = Some((f, sub(&p, e, f)));
            }
        }
        match found {
            Some((end, name)) => {
                out.extend(p.get(copied..s).unwrap_or(&[]).iter());
                match env.var(&name) {
                    Some(value) => out.extend(value.chars()),
                    None => out.extend(p.get(s..end).unwrap_or(&[]).iter()),
                }
                copied = end;
                s = end;
            }
            None => s += 1,
        }
    }
    out.extend(p.get(copied..).unwrap_or(&[]).iter());
    out.into_iter().collect()
}

fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let (initial, rest) = if !path.starts_with('/') {
        ("", path)
    } else if !path.get(1..).unwrap_or("").starts_with('/')
        || path.get(2..).unwrap_or("").starts_with('/')
    {
        ("/", path.get(1..).unwrap_or(""))
    } else {
        ("//", path.get(2..).unwrap_or(""))
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in rest.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (initial.is_empty() && comps.is_empty()) || comps.last() == Some(&"..") {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let out = alloc::format!("{initial}{}", comps.join("/"));
    if out.is_empty() { ".".into() } else { out }
}

// --------------------------------------------------------------------- ntpath

fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}

/// `ntpath.splitroot` (pure Python version), returns (drive, root, tail).
fn nt_splitroot(p: &str) -> (String, String, String) {
    let v = chars(p);
    let norm: Vec<char> = v
        .iter()
        .map(|c| if *c == '/' { '\\' } else { *c })
        .collect();
    let find = |from: usize| (from..norm.len()).find(|&x| norm.get(x) == Some(&'\\'));
    if norm.first() == Some(&'\\') {
        if norm.get(1) == Some(&'\\') {
            let head: String = norm.iter().take(8).collect::<String>().to_uppercase();
            let start = if head == "\\\\?\\UNC\\" { 8 } else { 2 };
            let Some(index) = find(start) else {
                return (p.into(), String::new(), String::new());
            };
            let Some(index2) = find(index + 1) else {
                return (p.into(), String::new(), String::new());
            };
            (
                sub(&v, 0, index2),
                sub(&v, index2, index2 + 1),
                sub(&v, index2 + 1, v.len()),
            )
        } else {
            (String::new(), sub(&v, 0, 1), sub(&v, 1, v.len()))
        }
    } else if norm.get(1) == Some(&':') {
        if norm.get(2) == Some(&'\\') {
            (sub(&v, 0, 2), sub(&v, 2, 3), sub(&v, 3, v.len()))
        } else {
            (sub(&v, 0, 2), String::new(), sub(&v, 2, v.len()))
        }
    } else {
        (String::new(), String::new(), p.into())
    }
}

fn nt_join(a: &str, b: &str) -> String {
    let (mut rd, mut rr, mut rp) = nt_splitroot(a);
    let (pd, pr, pp) = nt_splitroot(b);
    if !pr.is_empty() {
        if !pd.is_empty() || rd.is_empty() {
            rd = pd;
        }
        rr = pr;
        rp = pp;
    } else if !pd.is_empty() && pd != rd && pd.to_lowercase() != rd.to_lowercase() {
        rd = pd;
        rr = pr;
        rp = pp;
    } else {
        if !pd.is_empty() {
            rd = pd;
        }
        if rp.chars().last().is_some_and(|c| !is_sep(c)) {
            rp.push('\\');
        }
        rp.push_str(&pp);
    }
    if !rp.is_empty()
        && rr.is_empty()
        && rd.chars().last().is_some_and(|c| !(c == ':' || is_sep(c)))
    {
        return alloc::format!("{rd}\\{rp}");
    }
    alloc::format!("{rd}{rr}{rp}")
}

fn nt_split(p: &str) -> (String, String) {
    let (d, r, rest) = nt_splitroot(p);
    let v = chars(&rest);
    let mut i = v.len();
    while i > 0 && v.get(i - 1).is_some_and(|c| !is_sep(*c)) {
        i -= 1;
    }
    let head = sub(&v, 0, i);
    let tail = sub(&v, i, v.len());
    (
        alloc::format!("{d}{r}{}", head.trim_end_matches(is_sep)),
        tail,
    )
}

fn nt_expanduser(path: &str, env: &dyn PathEnv) -> String {
    if !path.starts_with('~') {
        return path.to_string();
    }
    let v = chars(path);
    let mut i = 1usize;
    while v.get(i).is_some_and(|c| !is_sep(*c)) {
        i += 1;
    }
    let mut userhome = if let Some(h) = env.var("USERPROFILE") {
        h
    } else if let Some(hp) = env.var("HOMEPATH") {
        nt_join(&env.var("HOMEDRIVE").unwrap_or_default(), &hp)
    } else {
        return path.to_string();
    };
    if i != 1 {
        let target = sub(&v, 1, i);
        let current = env.var("USERNAME");
        if current.as_deref() != Some(target.as_str()) {
            let base = nt_split(&userhome).1;
            if current.as_deref() != Some(base.as_str()) {
                return path.to_string();
            }
            userhome = nt_join(&nt_split(&userhome).0, &target);
        }
    }
    alloc::format!("{userhome}{}", sub(&v, i, v.len()))
}

fn nt_expandvars(path: &str, env: &dyn PathEnv) -> String {
    if !path.contains('$') && !path.contains('%') {
        return path.to_string();
    }
    let varchar = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut p = chars(path);
    let mut res = String::new();
    let mut index = 0usize;
    let pos = |p: &[char], from: usize, c: char| (from..p.len()).find(|&x| p.get(x) == Some(&c));
    while index < p.len() {
        let Some(&c) = p.get(index) else { break };
        if c == '\'' {
            p = p.get(index + 1..).unwrap_or(&[]).to_vec();
            match pos(&p, 0, '\'') {
                Some(ix) => {
                    res.push(c);
                    res.push_str(&sub(&p, 0, ix + 1));
                    index = ix;
                }
                None => {
                    res.push(c);
                    res.extend(p.iter());
                    index = p.len().saturating_sub(1);
                    if p.is_empty() {
                        break;
                    }
                }
            }
        } else if c == '%' {
            if p.get(index + 1) == Some(&'%') {
                res.push(c);
                index += 1;
            } else {
                p = p.get(index + 1..).unwrap_or(&[]).to_vec();
                match pos(&p, 0, '%') {
                    None => {
                        res.push('%');
                        res.extend(p.iter());
                        index = p.len().saturating_sub(1);
                        if p.is_empty() {
                            break;
                        }
                    }
                    Some(ix) => {
                        let var = sub(&p, 0, ix);
                        match env.var(&var) {
                            Some(v) => res.push_str(&v),
                            None => {
                                res.push('%');
                                res.push_str(&var);
                                res.push('%');
                            }
                        }
                        index = ix;
                    }
                }
            }
        } else if c == '$' {
            if p.get(index + 1) == Some(&'$') {
                res.push(c);
                index += 1;
            } else if p.get(index + 1) == Some(&'{') {
                p = p.get(index + 2..).unwrap_or(&[]).to_vec();
                match pos(&p, 0, '}') {
                    None => {
                        res.push_str("${");
                        res.extend(p.iter());
                        index = p.len().saturating_sub(1);
                        if p.is_empty() {
                            break;
                        }
                    }
                    Some(ix) => {
                        let var = sub(&p, 0, ix);
                        match env.var(&var) {
                            Some(v) => res.push_str(&v),
                            None => {
                                res.push_str("${");
                                res.push_str(&var);
                                res.push('}');
                            }
                        }
                        index = ix;
                    }
                }
            } else {
                let mut var = String::new();
                index += 1;
                let mut cur = p.get(index).copied();
                while let Some(ch) = cur.filter(|ch| varchar(*ch)) {
                    var.push(ch);
                    index += 1;
                    cur = p.get(index).copied();
                }
                match env.var(&var) {
                    Some(v) => res.push_str(&v),
                    None => {
                        res.push('$');
                        res.push_str(&var);
                    }
                }
                if cur.is_some() {
                    index -= 1;
                }
            }
        } else {
            res.push(c);
        }
        index += 1;
    }
    res
}

fn nt_normpath(path: &str) -> String {
    let path: String = path
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .collect();
    let (drive, root, rest) = nt_splitroot(&path);
    let prefix = alloc::format!("{drive}{root}");
    // A stack, one pass: removing from the middle of a Vec per component was quadratic
    // on a long run of separators (red team RT-DEC-02). Same rules as ntpath.normpath:
    // `.` and empty components vanish; `..` pops a real component, is dropped at the
    // root, and is kept when there is nothing to pop.
    let mut comps: Vec<&str> = Vec::new();
    for comp in rest.split('\\') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if comps.last().is_some_and(|c| *c != "..") {
                comps.pop();
            } else if comps.is_empty() && !root.is_empty() {
                // dropped: `..` at the root stays at the root
            } else {
                comps.push(comp);
            }
        } else {
            comps.push(comp);
        }
    }
    if prefix.is_empty() && comps.is_empty() {
        comps.push(".");
    }
    alloc::format!("{prefix}{}", comps.join("\\"))
}

fn nt_normcase(s: &str) -> String {
    s.replace('/', "\\").to_lowercase()
}

fn starts_with_drive(s: &str) -> bool {
    let mut c = s.chars();
    matches!((c.next(), c.next(), c.next()), (Some(a), Some(':'), Some(b)) if a.is_ascii_alphabetic() && is_sep(b))
}

/// Python `os.path.expandvars(os.path.expanduser(s))` for the given flavour.
fn expand(s: &str, env: &dyn PathEnv) -> String {
    match env.flavor() {
        Flavor::Posix => posix_expandvars(&posix_expanduser(s, env), env),
        Flavor::Nt => nt_expandvars(&nt_expanduser(s, env), env),
    }
}

/// `policy.normalize_path`.
pub fn normalize_path(s: &str, env: &dyn PathEnv) -> String {
    let s = s.strip_prefix("file://").unwrap_or(s);
    let s = expand(s, env);
    if starts_with_drive(&s) || s.starts_with("\\\\") || env.flavor() == Flavor::Nt {
        nt_normcase(&nt_normpath(&s)).replace('\\', "/")
    } else {
        posix_normpath(&s)
    }
}

/// Whether `s` has a `..` segment (separators `/` and `\`), as written or after `~` and
/// variable expansion. Lexical normalisation cancels such a segment against the one before
/// it, but on disk the one before it may be a symlink that points anywhere
/// (design/theory-gap.md E3), so the live path never auto-allows such a value
/// (task/decide-tighten).
pub fn has_parent_segment(s: &str, env: &dyn PathEnv) -> bool {
    let raw = s.strip_prefix("file://").unwrap_or(s);
    let dotdot = |t: &str| t.split(['/', '\\']).any(|seg| seg == "..");
    if dotdot(raw) || dotdot(&expand(raw, env)) {
        return true;
    }
    // A file URI is percent-decoded before use: `%2e%2e` (any case), `.%2e` and encoded
    // separators are a `..` segment too.
    let is_uri = s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:"));
    is_uri && dotdot(&decode_dots_and_seps(s))
}

/// Decodes `%2e`, `%2f` and `%5c` (any case); everything else is kept as written.
fn decode_dots_and_seps(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(rest.get(..i).unwrap_or(""));
        let code = rest.get(i + 1..i + 3).map(str::to_ascii_lowercase);
        match code.as_deref() {
            Some("2e") => out.push('.'),
            Some("2f") => out.push('/'),
            Some("5c") => out.push('\\'),
            _ => {
                out.push('%');
                rest = rest.get(i + 1..).unwrap_or("");
                continue;
            }
        }
        rest = rest.get(i + 3..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// The variables (and the home directory) `s` refers to that `env` does not define and whose
/// absence changes the expansion of `s`; empty when `s` expands fully. Used to refuse a policy
/// whose path pattern would otherwise silently never match (task/decide-tighten).
pub fn undefined_vars(s: &str, env: &dyn PathEnv) -> Vec<String> {
    struct Recording<'a> {
        inner: &'a dyn PathEnv,
        missing: core::cell::RefCell<Vec<String>>,
        filled: bool,
    }
    impl PathEnv for Recording<'_> {
        fn var(&self, name: &str) -> Option<String> {
            // A blank value is no value: `~` or `$X` would expand to nothing (RT-TIGHTEN-01).
            let v = self.inner.var(name).filter(|v| !v.trim().is_empty());
            if v.is_some() {
                return v;
            }
            if self.filled {
                return Some(alloc::format!("\u{0}{name}\u{0}"));
            }
            self.missing.borrow_mut().push(name.to_string());
            None
        }
        fn flavor(&self) -> Flavor {
            self.inner.flavor()
        }
    }
    let s = s.strip_prefix("file://").unwrap_or(s);
    let rec = Recording {
        inner: env,
        missing: core::cell::RefCell::new(Vec::new()),
        filled: false,
    };
    let plain = expand(s, &rec);
    let missing = rec.missing.into_inner();
    if missing.is_empty() {
        return missing;
    }
    let filled = Recording {
        inner: env,
        missing: core::cell::RefCell::new(Vec::new()),
        filled: true,
    };
    if expand(s, &filled) == plain {
        Vec::new()
    } else {
        missing
    }
}

/// `policy._is_pathlike`.
pub fn is_pathlike(s: &str) -> bool {
    !s.is_empty()
        && (["~", "/", "./", "../", "\\\\", "file://"]
            .iter()
            .any(|p| s.starts_with(p))
            || starts_with_drive(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn posix() -> FixedEnv {
        FixedEnv {
            flavor: Flavor::Posix,
            vars: alloc::vec![
                ("HOME".into(), "/home/u/".into()),
                ("X".into(), "xv".into())
            ],
        }
    }
    fn nt() -> FixedEnv {
        FixedEnv {
            flavor: Flavor::Nt,
            vars: alloc::vec![
                ("USERPROFILE".into(), "C:\\Users\\Bob".into()),
                ("USERNAME".into(), "Bob".into()),
                ("X".into(), "xv".into()),
            ],
        }
    }

    #[test]
    fn posix_paths() {
        let e = posix();
        assert_eq!(normalize_path("~/.ssh/id_rsa", &e), "/home/u/.ssh/id_rsa");
        assert_eq!(normalize_path("/a/b/../../../c", &e), "/c");
        assert_eq!(normalize_path("//a//b/", &e), "//a/b");
        assert_eq!(normalize_path("///a", &e), "/a");
        assert_eq!(normalize_path("$X/${X}/$Y", &e), "xv/xv/$Y");
        assert_eq!(normalize_path("file:///etc/./passwd", &e), "/etc/passwd");
        assert_eq!(normalize_path("../x", &e), "../x");
        assert_eq!(normalize_path("C:\\Users\\A\\..\\B", &e), "c:/users/b");
        assert_eq!(normalize_path("~", &e), "/home/u");
    }

    #[test]
    fn nt_paths() {
        let e = nt();
        assert_eq!(normalize_path("~/.ssh", &e), "c:/users/bob/.ssh");
        assert_eq!(normalize_path("~alice/x", &e), "c:/users/alice/x");
        assert_eq!(normalize_path("%X%\\a\\..\\b", &e), "xv/b");
        assert_eq!(normalize_path("'%X%'", &e), "'%x%'");
        assert_eq!(normalize_path("/etc/passwd", &e), "/etc/passwd");
        assert_eq!(normalize_path("\\\\srv\\share\\..\\x", &e), "//srv/share/x");
        assert_eq!(normalize_path("$X-$$", &e), "$x-$");
        assert_eq!(normalize_path("100%", &e), "100%");
    }

    #[test]
    fn pathlike() {
        for s in [
            "~", "/x", "./x", "../x", "\\\\h", "file://x", "c:\\x", "Z:/x",
        ] {
            assert!(is_pathlike(s), "{s}");
        }
        for s in ["", "x", ".x", "c:x", "1:/x", "me/*"] {
            assert!(!is_pathlike(s), "{s}");
        }
    }
}
