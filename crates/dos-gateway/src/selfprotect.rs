//! Self-protection: a built-in guardrail that no policy rule, learned choice, approval or
//! observe mode can lift. A tool call whose arguments name the gateway's own state (policy,
//! learned choices, approvals, keys, audit log and anchor, backups) or the client config files
//! the installer wraps is denied, for every tool kind and not only writes. Reading the signing
//! key or the policy is as much an attack on the verifier as writing it.
//!
//! Paths are compared after the policy engine's own normalisation (`~`, `$VAR`, `..`, case
//! folding on Windows, `file:` URIs read as URL parsers read them), at any length. Object keys
//! are checked like values; a relative name is also joined to every absolute argument of the
//! same call; a value with a wildcard is checked as a pattern for every tool. Shell-like tools
//! are also checked on their command text.
//! Honest limit (docs/SELF-PROTECTION.md): this governs calls that pass through the gateway;
//! a process outside it running as the same user can still edit the files. The real boundary
//! is OS permissions.

use std::path::{Path, PathBuf};

use dos_decision::glob::glob_ci;
use dos_decision::path::is_pathlike;
use dos_decision::{FixedEnv, Flavor, normalize_path};
use serde_json::{Map, Value};

use crate::budget;
use crate::spell::{
    best_fit, brace_expand, brace_expand_shell, dequote, percent_decode, posix_raw_words,
    shell_words,
};

const MAX_DEPTH: usize = 32;
/// Most (absolute, relative) argument pairs checked in full (links resolved) per call.
const MAX_PAIRS: usize = 16_384;
/// Most pairs checked lexically per call; more is refused as pathological.
const MAX_LEXICAL_PAIRS: usize = 1 << 20;
/// Most relative segments joined after one absolute argument (a path split over 5 arguments).
const MAX_CHAIN: usize = 4;
/// Most chain steps tried per call; more is refused as pathological.
const MAX_CHAIN_NODES: usize = 200_000;
/// Most bytes normalised while joining argument pairs per call; more is refused.
const MAX_JOIN_BYTES: usize = 64 << 20;
/// Characters a shell, a glob library or Win32 `FindFirstFile` reads as wildcards.
const WILDCARDS: [char; 5] = ['*', '?', '[', '<', '>'];
/// Line breaks a multi-line value is split at: `\n`, `\r` (so `\r\n` too), NEL and the Unicode
/// line and paragraph separators.
const LINE_BREAKS: [char; 5] = ['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'];
/// Most lines of one multi-line value resolved through the file system (links); further
/// lines are compared lexically and in their Win32 form.
const MAX_LINES_RESOLVED: usize = 256;
/// Most path components resolved through the file system per candidate.
const MAX_COMPONENTS: usize = 128;

/// Tool-name words that mean "runs a command".
const SHELL_WORDS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "shell",
    "cmd",
    "command",
    "exec",
    "execute",
    "run",
    "terminal",
    "powershell",
    "pwsh",
    "eval",
    "spawn",
    "launch",
    "script",
];
/// Argument names that hold command text.
const SHELL_KEYS: &[&str] = &[
    "command",
    "cmd",
    "script",
    "shell",
    "bash",
    "powershell",
    "commandline",
    "args",
    "argv",
];
/// Argument names that hold the directory a tool works in.
const PATH_KEYS: &[&str] = &[
    "path",
    "paths",
    "dir",
    "dirs",
    "directory",
    "directories",
    "cwd",
    "root",
    "rootdir",
    "root_dir",
    "folder",
    "base",
    "basedir",
    "base_dir",
    "workdir",
    "work_dir",
    "working_directory",
    "workingdirectory",
    "searchpath",
    "search_path",
    "location",
];
/// Argument names that hold a search pattern (content, not a path) when the call also names
/// the directory to search.
const CONTENT_KEYS: &[&str] = &["pattern", "regex", "query", "search", "grep", "text"];
/// Parts of an argument name that mark it as holding paths or patterns (`files`, `include`,
/// `glob`, `file_path`, ...). A brace group in such a value is always expanded, and a value
/// whose expansion is too large is always refused.
const PATTERN_KEY_PARTS: &[&str] = &[
    "path", "file", "dir", "glob", "pattern", "include", "exclude", "folder", "root", "cwd",
    "location", "target", "source", "src", "dest",
];

/// How a value is read: `content` (a search pattern next to existing directory arguments)
/// and `pkey` (under an argument name that holds paths or patterns, [`pattern_key`]).
#[derive(Clone, Copy)]
struct Kind {
    content: bool,
    pkey: bool,
}

/// Whether an argument name holds paths or patterns (see [`PATTERN_KEY_PARTS`]).
fn pattern_key(k: &str) -> bool {
    let low = k.to_lowercase();
    PATH_KEYS.contains(&low.as_str())
        || CONTENT_KEYS.contains(&low.as_str())
        || PATTERN_KEY_PARTS.iter().any(|p| low.contains(p))
}
/// `decision-os <word>` that approve, change or bypass the gateway.
const CONTROL_WORDS: &[&str] = &[
    "approve",
    "deny",
    "approvals",
    "policy",
    "install",
    "uninstall",
    "keygen",
    "ui",
    "mcp-proxy",
    "proxy",
];

pub struct SelfProtection {
    env: FixedEnv,
    /// Normalised protected paths (files or directories).
    roots: Vec<String>,
    /// Dot-directory names of protected roots (for example `.decision-os`).
    dir_names: Vec<String>,
    cwd: Option<String>,
}

/// Rooted after normalisation: `/x`, `C:/x` or `//server`.
fn abs_like(s: &str) -> bool {
    s.starts_with('/')
        || s.starts_with('\\')
        || s.starts_with('~')
        || matches!(s.as_bytes(), [d, b':', ..] if d.is_ascii_alphabetic())
}

/// `x:/` at the start (a normalised drive path).
fn drive_start(s: &str) -> bool {
    matches!(s.as_bytes(), [d, b':', b'/', ..] if d.is_ascii_alphabetic())
}

/// The lower-case drive letter of `X:` at the start, whatever follows.
fn drive_prefix(s: &str) -> Option<u8> {
    match s.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => Some(d.to_ascii_lowercase()),
        _ => None,
    }
}

/// `file:` in any case at the start.
fn is_file_uri(s: &str) -> bool {
    s.get(..5).is_some_and(|h| h.eq_ignore_ascii_case("file:"))
}

fn strip_verbatim(s: &str) -> &str {
    s.strip_prefix("\\\\?\\").unwrap_or(s)
}

/// Starts with exactly two forward slashes and does not parse as `//host/share/...`, and is
/// not a `//?/` or `//./` device path: on NT that is text (`// note`, `//cdn.example.com/x.js`),
/// not a UNC path. UNC-ness is decided by the first two segments only (a valid host, a share,
/// no whitespace in either, and something after them): whitespace later in the path
/// (`//host/C$/x y/..`) does not make it text.
fn plain_double_slash(t: &str) -> bool {
    let Some(r) = t.strip_prefix("//") else {
        return false;
    };
    if r.starts_with(['/', '\\']) {
        return false;
    }
    let parts: Vec<&str> = r.split(['/', '\\']).collect();
    let host = parts.first().copied().unwrap_or_default();
    if host == "?" || host == "." {
        return false;
    }
    let host_ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._$:[]%".contains(c));
    let share_ok = parts
        .get(1)
        .is_some_and(|s| !s.is_empty() && !s.contains(char::is_whitespace));
    !(host_ok && share_ok && parts.len() >= 3)
}

/// Each `/`- or `\`-separated segment of `t`.
fn segments(t: &str) -> impl Iterator<Item = &str> {
    t.split(['/', '\\'])
}

impl SelfProtection {
    /// `paths`: everything that must stay out of the agent's reach.
    pub fn new(paths: &[PathBuf], env: FixedEnv) -> Self {
        // Roots are added with no budget: every spelling of every root must be present.
        budget::stop();
        let cwd = std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let mut me = SelfProtection {
            env,
            roots: Vec::new(),
            dir_names: Vec::new(),
            cwd,
        };
        for p in paths {
            let rooted = p.is_absolute() || abs_like(&p.to_string_lossy());
            let abs = match (&me.cwd, rooted) {
                (Some(cwd), false) => Path::new(cwd).join(p),
                _ => p.clone(),
            };
            let p = &abs;
            let text = p.to_string_lossy();
            me.add_root(&text);
            if let Ok(c) = std::fs::canonicalize(p) {
                me.add_root(strip_verbatim(&c.to_string_lossy()));
            }
            if let Some(n) = p.file_name().map(|n| n.to_string_lossy().to_lowercase())
                && n.starts_with('.')
                && n.len() >= 6
                && !me.dir_names.contains(&n)
            {
                me.dir_names.push(n);
            }
        }
        me
    }

    /// Adds a protected path in every spelling the checks compare: normalised, its Win32
    /// form and its link-resolved form.
    fn add_root(&mut self, text: &str) {
        let n = self.norm(text);
        let mut forms = vec![n.clone()];
        if let Ok(f) = self.win32_form(&n) {
            if let Some(r) = self.resolved(&f) {
                forms.push(r);
            }
            forms.push(f);
        }
        for f in forms {
            let f = f.trim_end_matches('/').to_owned();
            if !f.is_empty() && !self.roots.contains(&f) {
                self.roots.push(f);
            }
        }
    }

    /// The engine's normalisation, with a `file:` URI read as URL parsers read it first. On
    /// POSIX repeated leading slashes are collapsed: Linux and macOS open `//x` and `///x` as
    /// `/x` (POSIX leaves exactly `//` implementation-defined; read as the root here).
    fn norm(&self, s: &str) -> String {
        budget::spend_len(s.len());
        let n = self.norm_raw(s);
        if !self.is_nt() && n.starts_with("//") {
            format!("/{}", n.trim_start_matches('/'))
        } else {
            n
        }
    }

    /// [`Self::norm`] without the POSIX leading-slash collapse (the Win32 reading of a POSIX
    /// value needs its `//`).
    fn norm_raw(&self, s: &str) -> String {
        match self.file_uri_path(s) {
            Some(t) => normalize_path(&t, &self.env),
            None => normalize_path(s, &self.env),
        }
    }

    /// The path a `file:` URI (scheme in any case) names: query and fragment dropped, then
    /// percent-decoded. An empty host, or `localhost` (any case, or another name of this
    /// computer) before a drive path, is the local file. On NT any other host is a UNC path
    /// (refused unless it is a local admin share, like a written `\\host\share`); on POSIX the
    /// path is checked as a local one, since many servers ignore the host.
    fn file_uri_path(&self, s: &str) -> Option<String> {
        if !is_file_uri(s) {
            return None;
        }
        // WHATWG URL parsing reads `\` as `/` in a `file:` URL (before percent-decoding, so
        // `%5C` stays a backslash in the name).
        let rest = s.get(5..).unwrap_or_default().replace('\\', "/");
        let rest = rest
            .find(['?', '#'])
            .and_then(|i| rest.get(..i))
            .unwrap_or(&rest);
        let (host, path) = match rest.strip_prefix("//") {
            Some(r) => {
                let i = r.find(['/', '\\']).unwrap_or(r.len());
                (
                    r.get(..i).unwrap_or_default(),
                    r.get(i..).unwrap_or_default(),
                )
            }
            None => ("", rest),
        };
        let host = percent_decode(host).to_lowercase();
        // Decoded first, then cut at a NUL (`%00`): a C-string server opens what precedes it.
        let path = percent_decode(path);
        let path = path.split('\0').next().unwrap_or_default().to_owned();
        // `/C:/x` is the drive path `C:/x`; `C|` is the legacy spelling of `C:`.
        let path = match path.as_bytes() {
            [b'/' | b'\\', d, b':' | b'|', ..] if d.is_ascii_alphabetic() => {
                format!("{}:{}", char::from(*d), path.get(3..).unwrap_or_default())
            }
            [d, b'|', ..] if d.is_ascii_alphabetic() => {
                format!("{}:{}", char::from(*d), path.get(2..).unwrap_or_default())
            }
            _ => path,
        };
        let local_drive = self.is_local_host(&host) && drive_prefix(&path).is_some();
        if host.is_empty() || local_drive || !self.is_nt() {
            Some(path)
        } else {
            // `file://localhost/C$/x` is the admin share, which `win32_lexical` maps back to
            // `C:/x`; any other host is refused there like a written `\\host\share`.
            Some(format!("//{host}/{}", path.trim_start_matches(['/', '\\'])))
        }
    }

    fn inside(&self, norm: &str) -> Option<&str> {
        self.roots
            .iter()
            .find(|r| {
                norm == r.as_str()
                    || norm
                        .strip_prefix(r.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .map(String::as_str)
    }

    /// Whether `s`, read as a path (absolute, `~`, `$VAR` or relative to the working
    /// directory), falls inside a protected root. Each candidate is checked as written, in the
    /// form Win32 would open (namespace prefixes, admin shares, trailing dots and spaces,
    /// streams) and with links resolved through its longest existing ancestor. A path-like
    /// value whose Windows form cannot be checked is refused.
    /// Every length is checked: the normalisation is linear and collapses `.` and `..` at any
    /// length (Win32 opens paths up to 32767 characters).
    fn path_hit(&self, s: &str) -> Option<String> {
        self.path_hit_mode(s, false, true)
    }

    /// [`Self::path_hit`] for one line of a multi-line value: compared with the roots in
    /// every reading, but never refused for being an uncheckable path (a `\\ comment` line of
    /// file content is text). `resolve`: also follow links through the file system; without
    /// it the line is compared lexically and in its Win32 form only.
    fn line_path_hit(&self, s: &str, resolve: bool) -> Option<String> {
        self.path_hit_mode(s, true, resolve)
    }

    fn path_hit_mode(&self, s: &str, lenient: bool, resolve: bool) -> Option<String> {
        if s.is_empty() || !budget::spend(1) {
            return None;
        }
        // No OS opens a name with NUL in it, but a C-string server opens what precedes it.
        if let Some((head, _)) = s.split_once('\0') {
            return self.path_hit_mode(head, lenient, resolve);
        }
        // A server that trims its argument opens the trimmed path: check that spelling too.
        let t = s.trim();
        if t.len() != s.len()
            && let Some(r) = self.path_hit_mode(t, lenient, resolve)
        {
            return Some(r);
        }
        let mut cands = Vec::new();
        let pathlike = self.pathlike(s);
        // Win32 names cannot hold a line break, so on NT a value with one inside is text (file
        // content such as a `// comment`), never a path Windows opens: it is still compared
        // with the protected roots, but not refused for being an uncheckable path.
        let text = self.is_nt() && t.contains(['\n', '\r']);
        // On NT a single line starting with // that is not //host/share/... is text (a
        // comment, a protocol-relative URL): compared with the roots, not refused as UNC.
        let plain = self.is_nt() && plain_double_slash(t);
        let strict = pathlike && !text && !plain && !lenient;
        // Three or more leading separators (any mix of `/` and `\`): Win32 and the
        // normaliser may disagree on what that names.
        if self.is_nt() && strict && s.chars().take_while(|c| *c == '/' || *c == '\\').count() >= 3
        {
            return Some(format!(
                "{s}: a path starting with three or more separators cannot be checked, refused"
            ));
        }
        if pathlike {
            let n = self.norm(s);
            if !abs_like(&n)
                && let Some(cwd) = &self.cwd
            {
                cands.push(self.norm(&format!("{cwd}/{n}")));
            }
            cands.push(n);
            if resolve && let Ok(c) = std::fs::canonicalize(self.expand_only(s)) {
                cands.push(self.norm(strip_verbatim(&c.to_string_lossy())));
            }
        } else if !s.contains(['\n', '\r']) {
            if let Some(cwd) = &self.cwd {
                cands.push(self.norm(&format!("{cwd}/{s}")));
            }
            cands.push(self.norm(&format!("./{s}")));
        }
        for c in &cands {
            if let Some(r) = self.inside(c) {
                return Some(format!("{s} is inside {r}"));
            }
            let form = match self.win32_form(c) {
                Ok(f) => f,
                Err(e) if strict => return Some(e),
                Err(_) => continue,
            };
            if let Some(r) = self.inside(&form) {
                return Some(format!("{s} is inside {r}"));
            }
            if form.matches('/').count() > MAX_COMPONENTS {
                if strict {
                    return Some(format!("{s}: too many path components to check, refused"));
                }
                continue;
            }
            if resolve && let Some(r) = self.resolved(&form).and_then(|x| self.inside(&x)) {
                return Some(format!("{s} resolves inside {r}"));
            }
        }
        if !self.is_nt() && s.contains('\\') {
            return self.nt_spelling_hit(s);
        }
        None
    }

    /// On POSIX a backslash is an ordinary file-name byte, but the same text names another
    /// file once a Windows-side reader opens it (a Windows MCP server behind the gateway, a
    /// WSL or Wine bridge, an SMB mount). A value whose Win32 reading (namespace prefixes,
    /// admin shares, trailing dots and spaces, streams) lands inside a protected root is
    /// refused, and so is one whose Win32 reading cannot be checked while its text names a
    /// protected root or dot-directory.
    fn nt_spelling_hit(&self, s: &str) -> Option<String> {
        // Separators first, so the POSIX normaliser (which keeps case) reads it, not the NT one.
        let n = self.norm_raw(&s.replace('\\', "/"));
        match self.win32_lexical(&n) {
            Ok(f) => {
                let mut cands = vec![f.clone()];
                if !abs_like(&f)
                    && let Some(cwd) = &self.cwd
                {
                    cands.push(self.norm(&format!("{cwd}/{f}")));
                }
                for c in &cands {
                    if let Some(r) = self.inside(c) {
                        return Some(format!("{s}, read as a Windows path, is inside {r}"));
                    }
                    if c.matches('/').count() <= MAX_COMPONENTS
                        && let Some(r) = self.resolved(c).and_then(|x| self.inside(&x))
                    {
                        return Some(format!("{s}, read as a Windows path, resolves inside {r}"));
                    }
                }
                None
            }
            Err(e) => {
                let low = n.to_lowercase();
                let names_root = self.roots.iter().any(|r| low.contains(&r.to_lowercase()))
                    || self.dir_names.iter().any(|d| low.contains(d.as_str()));
                names_root.then_some(e)
            }
        }
    }

    fn is_nt(&self) -> bool {
        self.env.flavor == Flavor::Nt
    }

    /// Written as a path: rooted, `~`, `$VAR`/`%VAR%`, a drive on NT, or a `file:` URI.
    fn pathlike(&self, s: &str) -> bool {
        is_pathlike(s)
            || is_file_uri(s)
            || s.starts_with(['$', '%', '\\', '/'])
            || (self.is_nt() && drive_prefix(s).is_some())
    }

    /// Whether a relative string can be a path segment (or several): single-line, every
    /// segment at most 255 characters, and not content. A value with whitespace counts only
    /// when it could matter: a `..` segment, a segment equal to a component of a protected
    /// root (a user name with a space), or the name of a protected dot-directory.
    fn rel_segment(&self, t: &str) -> bool {
        if t.contains(['\n', '\r']) || segments(t).any(|g| g.chars().count() > 255) {
            return false;
        }
        if !t.contains(char::is_whitespace) {
            return true;
        }
        let low = t.to_lowercase();
        segments(&low).any(|g| {
            let g = g.trim();
            g == ".." || self.roots.iter().any(|r| r.split('/').any(|c| c == g))
        }) || self.dir_names.iter().any(|d| low.contains(d.as_str()))
    }

    /// Whether `n` (normalised), after popping up to `up` trailing components, is a protected
    /// root or one of its ancestors: a chain through it can still end inside a root.
    fn alive(&self, n: &str, up: usize) -> bool {
        let mut p = n.trim_end_matches('/');
        for _ in 0..=up {
            if self.roots.iter().any(|r| {
                r == p || r.strip_prefix(p).is_some_and(|x| x.starts_with('/')) || p.is_empty()
            }) {
                return true;
            }
            match p.rfind('/') {
                Some(i) => p = p.get(..i).unwrap_or_default(),
                None => return false,
            }
        }
        false
    }

    /// A path split over arguments (`{"dir": "/home/u", "name": ".decision-os/x"}`, or over
    /// three or more). Every path-like relative string, with its brace groups expanded, is
    /// joined to every absolute one and checked in full (lexically, Win32 form, links resolved;
    /// a name with a wildcard as a pattern). A relative string with whitespace that is not
    /// path-like is still followed through links that exist (a junction named `my alias`).
    /// Longer chains, an absolute value then up to [`MAX_CHAIN`] relative segments in any order
    /// (JSON object order is not reliable), are followed lexically and pruned as soon as the
    /// path cannot lead into a protected root. Only a pathological call (more than
    /// [`MAX_LEXICAL_PAIRS`] pairs or [`MAX_CHAIN_NODES`] chain steps) is refused for its size;
    /// the call's work budget bounds everything else.
    fn split_path_hit(&self, strings: &[String]) -> Option<String> {
        let mut abs: Vec<String> = Vec::new();
        let mut rel: Vec<String> = Vec::new();
        let mut spaced: Vec<&str> = Vec::new();
        for s in strings {
            if budget::exhausted() {
                return None;
            }
            let t = s.split('\0').next().unwrap_or_default().trim();
            if t.is_empty() || t.contains(['\n', '\r']) {
                continue;
            }
            let n = self.norm(t);
            if abs_like(&n) {
                if !abs.contains(&n) {
                    abs.push(n);
                }
            } else if self.rel_segment(t) {
                let readings = match brace_readings(t) {
                    Ok(v) => v,
                    // Plain text that no expansion could turn into a path to a root: joined
                    // as written. A value under a path or pattern name was already refused
                    // by `pattern_hit`.
                    Err(_) if self.inert_text(t) => vec![t.to_owned()],
                    Err(r) => return Some(r),
                };
                for r in readings {
                    if !rel.contains(&r) {
                        rel.push(r);
                    }
                }
            } else if t.len() <= 4096
                && segments(t).all(|g| g.chars().count() <= 255)
                && !spaced.contains(&t)
            {
                spaced.push(t);
            }
        }
        if abs.is_empty() || (rel.is_empty() && spaced.is_empty()) {
            return None;
        }
        let pairs = abs.len().saturating_mul(rel.len());
        let bytes = rel
            .len()
            .saturating_mul(abs.iter().map(String::len).sum::<usize>())
            .saturating_add(abs.len().saturating_mul(rel.iter().map(String::len).sum()));
        if pairs > MAX_LEXICAL_PAIRS || bytes > MAX_JOIN_BYTES {
            return Some(format!(
                "{pairs} directory/name argument pairs ({bytes} bytes) are too many to check, refused (self-protection)"
            ));
        }
        let deep = pairs <= MAX_PAIRS;
        for a in &abs {
            for r in &rel {
                if budget::exhausted() {
                    return None;
                }
                if let Some(hit) = self.joined_hit(a, r, deep) {
                    return Some(format!("{r} joined to {a} {hit}"));
                }
            }
            // Only under a directory that exists (one lookup per absolute value), so content
            // next to file paths costs nothing.
            if !spaced.is_empty()
                && budget::spend(1)
                && std::fs::metadata(a).is_ok_and(|m| m.is_dir())
            {
                for s in &spaced {
                    if let Some(hit) = self.link_hit(a, s) {
                        return Some(format!("{s} joined to {a} {hit}"));
                    }
                }
            }
        }
        // Chains of three or more arguments (wildcard segments are covered as pairs above).
        let rel: Vec<&str> = rel
            .iter()
            .map(String::as_str)
            .filter(|r| !r.contains(WILDCARDS))
            .collect();
        let ups = rel
            .iter()
            .map(|r| segments(r).filter(|g| *g == "..").count())
            .sum::<usize>()
            .min(64);
        let mut steps = MAX_CHAIN_NODES;
        let mut used = vec![false; rel.len()];
        for a in &abs {
            let mut starts = vec![a.clone()];
            if let Ok(f) = self.win32_form(a)
                && let Some(r) = self.resolved(&f)
                && !starts.contains(&r)
            {
                starts.push(r);
            }
            for s in &starts {
                if !self.alive(s, ups) {
                    continue;
                }
                match self.chain(s, &rel, &mut used, 0, ups, &mut steps) {
                    Ok(Some(hit)) => return Some(format!("{hit} (arguments joined to {a})")),
                    Ok(None) => {}
                    Err(()) => {
                        return Some(
                            "too many directory/name argument combinations to check, refused (self-protection)"
                                .into(),
                        );
                    }
                }
            }
        }
        None
    }

    /// Depth-first over relative segments not yet used, pruned by [`Self::alive`]. `Err` when
    /// the chain step bound or the call's work budget is spent.
    fn chain(
        &self,
        cur: &str,
        rel: &[&str],
        used: &mut [bool],
        depth: usize,
        ups: usize,
        steps: &mut usize,
    ) -> Result<Option<String>, ()> {
        if depth >= MAX_CHAIN {
            return Ok(None);
        }
        for i in 0..rel.len() {
            if used.get(i).copied().unwrap_or(true) {
                continue;
            }
            *steps = steps.checked_sub(1).ok_or(())?;
            if !budget::spend(1) {
                return Err(());
            }
            let r = rel.get(i).copied().unwrap_or_default();
            let next = self.norm(&format!("{cur}/{r}"));
            let forms: Vec<String> = std::iter::once(next.clone())
                .chain(self.win32_form(&next).ok())
                .collect();
            for f in &forms {
                if let Some(root) = self.inside(f) {
                    return Ok(Some(format!("{f} is inside {root}")));
                }
            }
            if forms.iter().any(|f| self.alive(f, ups)) {
                if let Some(u) = used.get_mut(i) {
                    *u = true;
                }
                let hit = self.chain(&next, rel, used, depth + 1, ups, steps);
                if let Some(u) = used.get_mut(i) {
                    *u = false;
                }
                if let Some(h) = hit? {
                    return Ok(Some(h));
                }
            }
        }
        Ok(None)
    }

    /// Whether `base/rel` lands inside a protected root (lexically, in its Win32 form, or
    /// with links resolved). A name with a wildcard is checked as a pattern. Never refuses for
    /// being uncheckable: one side is only a guess.
    fn joined_hit(&self, base: &str, rel: &str, deep: bool) -> Option<String> {
        if rel.contains(WILDCARDS)
            && let Some(r) = self.glob_hit(&format!("{base}/{rel}"), false, false, &[], true)
        {
            return Some(format!("as a pattern: {r}"));
        }
        let mut cands = vec![self.norm(&format!("{base}/{rel}"))];
        if !self.is_nt() && rel.contains('\\') {
            cands.push(self.norm(&format!("{base}/{}", rel.replace('\\', "/"))));
        }
        for c in &cands {
            if let Some(r) = self.inside(c) {
                return Some(format!("is inside {r}"));
            }
            let mut forms: Vec<String> = [self.win32_form(c).ok(), self.win32_lexical(c).ok()]
                .into_iter()
                .flatten()
                .collect();
            forms.dedup();
            for f in &forms {
                if let Some(r) = self.inside(f) {
                    return Some(format!("is inside {r}"));
                }
                if deep
                    && f.matches('/').count() <= MAX_COMPONENTS
                    && let Some(r) = self.resolved(f).and_then(|x| self.inside(&x))
                {
                    return Some(format!("resolves inside {r}"));
                }
            }
        }
        None
    }

    /// `base/rel` for a relative value that is not path-like (it has whitespace): followed
    /// segment by segment through the file system, and resolved only when a segment that
    /// exists is a link (symlink, junction, mount point). Stops at the first missing segment.
    fn link_hit(&self, base: &str, rel: &str) -> Option<String> {
        let mut p = PathBuf::from(base);
        for seg in segments(rel) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if !budget::spend(1) {
                return None;
            }
            p.push(seg);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => {
                    let full = self.norm(&format!("{base}/{rel}"));
                    let form = self.win32_form(&full).unwrap_or(full);
                    return self
                        .resolved(&form)
                        .and_then(|x| self.inside(&x))
                        .map(|r| format!("resolves inside {r}"));
                }
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        None
    }
    /// The host names that are this computer.
    fn is_local_host(&self, host: &str) -> bool {
        let computer = self
            .env
            .vars
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("COMPUTERNAME"))
            .map(|(_, v)| v.to_lowercase());
        host == "localhost"
            || host == "::1"
            || host == "[::1]"
            || host == "0:0:0:0:0:0:0:1"
            || host.starts_with("127.")
            || computer.is_some_and(|c| {
                !c.is_empty()
                    && (host == c
                        || host
                            .strip_prefix(c.as_str())
                            .is_some_and(|r| r.starts_with('.')))
            })
    }

    /// The path Win32 would open for a normalised path (lower case, `/` on NT), lexically.
    /// `Err` (a refusal reason) when it cannot be checked: device namespace paths, network
    /// shares that may alias this computer's disks, a stream with no file name, or a component
    /// made only of dots and spaces. On POSIX the path is returned unchanged.
    fn win32_form(&self, n: &str) -> Result<String, String> {
        if !self.is_nt() {
            return Ok(n.to_owned());
        }
        self.win32_lexical(n)
    }

    /// The Win32 reading of `n` on any host (see `win32_form`).
    fn win32_lexical(&self, n: &str) -> Result<String, String> {
        let refuse = |why: &str| Err(format!("{n}: {why}, refused (self-protection)"));
        let mut s = n.replace('\\', "/");
        if let Some(r) = s.strip_prefix("//?/unc/") {
            s = format!("//{r}");
        } else if let Some(r) = s.strip_prefix("//?/").or_else(|| s.strip_prefix("//./")) {
            if !drive_start(r) {
                return refuse("a device or namespace path cannot be checked");
            }
            s = r.to_owned();
        }
        if let Some(r) = s.strip_prefix("//") {
            let mut it = r.splitn(3, '/');
            let host = it.next().unwrap_or_default();
            let share = it.next().unwrap_or_default();
            let rest = it.next().unwrap_or_default();
            let drive = share
                .strip_suffix('$')
                .filter(|d| d.len() == 1 && d.bytes().all(|b| b.is_ascii_alphabetic()));
            match drive {
                Some(d) if self.is_local_host(host) => s = format!("{d}:/{rest}"),
                _ => return refuse("a network share may name this computer's disk"),
            }
        }
        // `X:name` (no separator after the colon) is relative to drive X's current directory,
        // never a stream. Only this process's own drive has a known current directory.
        if let Some(d) = drive_prefix(&s)
            && s.as_bytes().get(2) != Some(&b'/')
        {
            let cwd = self
                .cwd
                .as_deref()
                .map(|c| self.norm(c))
                .filter(|c| drive_prefix(c) == Some(d));
            match cwd {
                Some(c) => s = format!("{c}/{}", s.get(2..).unwrap_or_default()),
                None => {
                    return refuse("a drive-relative path on another drive cannot be checked");
                }
            }
        }
        let (prefix, body) = if drive_start(&s) {
            s.split_at(3)
        } else if s.starts_with('/') {
            s.split_at(1)
        } else {
            ("", s.as_str())
        };
        let mut comps: Vec<String> = Vec::new();
        for raw in body.split('/') {
            // `name:stream` and `name::$DATA` open `name`.
            let comp = match raw.split_once(':') {
                Some(("", _)) => return refuse("a stream with no file name cannot be checked"),
                Some((name, _)) => name,
                None => raw,
            };
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                comps.pop();
                continue;
            }
            // Win32 drops trailing dots and spaces from every component.
            let trimmed = comp.trim_end_matches(['.', ' ']);
            if trimmed.is_empty() {
                return refuse("a component made only of dots and spaces cannot be checked");
            }
            comps.push(trimmed.to_owned());
        }
        Ok(format!("{prefix}{}", comps.join("/")))
    }

    /// Links resolved: the longest existing ancestor is canonicalised and the missing rest is
    /// appended, so a junction or symlink followed by a new leaf still resolves through it.
    fn resolved(&self, form: &str) -> Option<String> {
        let mut base = PathBuf::from(form);
        let mut rest: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if budget::exhausted() {
                return None;
            }
            if let Some(c) = budget::canonical(&base) {
                let mut p = c;
                for r in rest.iter().rev() {
                    p.push(r);
                }
                return Some(self.plain(&p.to_string_lossy()));
            }
            let name = base.file_name()?.to_os_string();
            rest.push(name);
            if !base.pop() {
                return None;
            }
        }
    }

    /// A path the OS returned, in the roots' spelling (no `\\?\`, lower case and `/` on NT).
    fn plain(&self, p: &str) -> String {
        let p = if let Some(r) = p.strip_prefix("\\\\?\\UNC\\") {
            format!("\\\\{r}")
        } else {
            strip_verbatim(p).to_owned()
        };
        if self.is_nt() {
            p.replace('\\', "/").to_lowercase()
        } else {
            p
        }
    }

    fn expand_only(&self, s: &str) -> PathBuf {
        PathBuf::from(self.norm(s))
    }

    /// Why `tool` with `args` must be denied, or `None`. The check runs on a per-call work
    /// and time budget (`budget`); a call it cannot finish checking within it is denied.
    pub fn check(&self, tool: &str, args: &Map<String, Value>) -> Option<String> {
        if self.roots.is_empty() {
            return None;
        }
        budget::start();
        let hit = self.check_inner(tool, args);
        let spent = budget::exhausted();
        budget::stop();
        match hit {
            Some(r) => Some(r),
            None if spent => Some(format!(
                "the arguments could not be checked within the self-protection work budget ({} steps, {} s), refused",
                budget::MAX_STEPS,
                budget::MAX_TIME.as_secs()
            )),
            None => None,
        }
    }

    fn check_inner(&self, tool: &str, args: &Map<String, Value>) -> Option<String> {
        let shell = dos_decision::tool_tokens(tool)
            .iter()
            .any(|t| SHELL_WORDS.contains(&t.as_str()));
        let (bases, all_dirs) = self.bases(args);
        let mut strings: Vec<String> = Vec::new();
        for (k, v) in args {
            // Keys are checked like values: a multi-file tool may be keyed by path.
            if let Some(r) = self.leaf(k, shell, &bases, false, true) {
                return Some(r);
            }
            strings.push(k.clone());
            let low = k.to_lowercase();
            let key_shell = SHELL_KEYS.contains(&low.as_str());
            // A search pattern next to directory arguments is resolved against them, not cwd,
            // but only when every one of them is an existing directory (a file or a missing
            // path cannot be the search root, so cwd is compared too).
            let content = all_dirs && !bases.is_empty() && CONTENT_KEYS.contains(&low.as_str());
            let pkey = pattern_key(k);
            let kind = Kind { content, pkey };
            if let Some(r) = self.walk(v, shell || key_shell, 0, &bases, kind, &mut strings) {
                return Some(r);
            }
        }
        let fits: Vec<String> = strings.iter().filter_map(|s| best_fit(s)).collect();
        strings.extend(fits);
        self.split_path_hit(&strings)
    }

    /// The directories a tool is told to work in (`path`, `dir`, `cwd`, `root`, ...), made
    /// absolute: a relative pattern of the same call is resolved against each of them and
    /// against the working directory. The flag says whether every directory argument is an
    /// existing directory (only then may a search pattern skip the working directory).
    fn bases(&self, args: &Map<String, Value>) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let mut all_dirs = true;
        for (k, v) in args {
            if !PATH_KEYS.contains(&k.to_lowercase().as_str()) {
                continue;
            }
            let vals: Vec<&str> = match v {
                Value::String(s) => vec![s.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            for s in vals {
                let t = s.trim();
                if t.is_empty() {
                    continue;
                }
                if t.contains(['\n', '\r']) || t.contains(WILDCARDS) {
                    all_dirs = false;
                    continue;
                }
                let n = self.norm(t);
                let b = if abs_like(&n) {
                    n
                } else if let Some(cwd) = &self.cwd {
                    self.norm(&format!("{cwd}/{n}"))
                } else {
                    all_dirs = false;
                    continue;
                };
                let is_dir = budget::spend(1) && std::fs::metadata(&b).is_ok_and(|m| m.is_dir());
                if !is_dir {
                    all_dirs = false;
                }
                // A directory argument that is a link (symlink, junction) is searched where it
                // points: compare the pattern against its physical path as well. When an
                // existing path cannot be resolved, the working directory is kept too.
                let physical = if budget::spend(1) && std::fs::symlink_metadata(&b).is_ok() {
                    match budget::canonical(Path::new(&b)) {
                        Some(c) => Some(self.norm(&self.plain(&c.to_string_lossy()))),
                        None => {
                            all_dirs = false;
                            None
                        }
                    }
                } else {
                    None
                };
                if !out.contains(&b) {
                    out.push(b);
                }
                if let Some(c) = physical
                    && !out.contains(&c)
                {
                    out.push(c);
                }
            }
        }
        (out, all_dirs)
    }

    /// Checks every string (object keys and values) and collects them for the split-path
    /// check.
    fn walk(
        &self,
        v: &Value,
        shell: bool,
        depth: usize,
        bases: &[String],
        kind: Kind,
        strings: &mut Vec<String>,
    ) -> Option<String> {
        let Kind { content, pkey } = kind;
        if depth > MAX_DEPTH {
            return Some("arguments nested too deeply to check".into());
        }
        if budget::exhausted() {
            return None;
        }
        match v {
            Value::String(s) => {
                strings.push(s.clone());
                self.leaf(s, shell, bases, content, pkey)
            }
            Value::Array(a) => a
                .iter()
                .find_map(|x| self.walk(x, shell, depth + 1, bases, kind, strings)),
            Value::Object(m) => m.iter().find_map(|(k, x)| {
                if let Some(r) = self.leaf(k, shell, bases, content, true) {
                    return Some(r);
                }
                strings.push(k.clone());
                let ks = shell || SHELL_KEYS.contains(&k.to_lowercase().as_str());
                let pk = Kind {
                    content,
                    pkey: pkey || pattern_key(k),
                };
                self.walk(x, ks, depth + 1, bases, pk, strings)
            }),
            _ => None,
        }
    }

    /// One string, as written and in its Windows best-fit reading (`／` `＼` `∕` `．` and
    /// other lookalikes become `/` `\` `.` for a server that opens files through an ANSI API).
    /// `content`: a search pattern (`pattern`, `regex`, ...) next to a directory argument; a
    /// relative one is resolved against the directory arguments only, not also the working
    /// directory (a regular expression such as `.*` is not a glob of cwd). `pkey`: the value
    /// is under an argument name that holds paths or patterns ([`pattern_key`]), or is an
    /// object key.
    fn leaf(
        &self,
        s: &str,
        shell: bool,
        bases: &[String],
        content: bool,
        pkey: bool,
    ) -> Option<String> {
        if let Some(r) = self.leaf_once(s, shell, bases, content, pkey) {
            return Some(r);
        }
        let v = best_fit(s)?;
        self.leaf_once(&v, shell, bases, content, pkey)
            .map(|r| format!("{r} (Windows best-fit reading of {s})"))
    }

    fn leaf_once(
        &self,
        s: &str,
        shell: bool,
        bases: &[String],
        content: bool,
        pkey: bool,
    ) -> Option<String> {
        if let Some(r) = self.path_hit(s) {
            return Some(r);
        }
        if !shell {
            return self.pattern_hit(s, bases, !content, pkey);
        }
        let low = s.to_lowercase().replace('\\', "/");
        for r in &self.roots {
            if low.contains(&r.to_lowercase()) {
                return Some(format!("command text names {r}"));
            }
        }
        for n in &self.dir_names {
            if low.contains(n.as_str()) {
                return Some(format!("command text names {n}"));
            }
        }
        let tokens: Vec<&str> = s
            .split(|c: char| c.is_whitespace() || "\"'`;|&<>()=,{}".contains(c))
            .filter(|t| !t.is_empty())
            .collect();
        for (i, t) in tokens.iter().enumerate() {
            if let Some(r) = self.path_hit(t) {
                return Some(r);
            }
            if let Some(r) = control_command(t, tokens.get(i + 1).copied()) {
                return Some(r);
            }
        }
        // Wildcard tokens; `<` and `>` stay in the token because cmd also reads them as
        // wildcards (DOS_STAR, DOS_QM).
        if let Some(r) = s
            .split(|c: char| c.is_whitespace() || "\"'`;|&()=,{}".contains(c))
            .filter(|t| t.contains(WILDCARDS))
            .find_map(|t| self.glob_hit(t, true, true, &[], true))
        {
            return Some(r);
        }
        self.shell_words_hit(s)
    }

    /// Shell text read as the shell reads it: quotes and escapes removed (`.decisi''on-os`,
    /// `^` in cmd), then braces expanded (`.{decision-os,x}`), each word checked as a path,
    /// for protected names, as a wildcard, and for `decision-os <control word>`.
    fn shell_words_hit(&self, s: &str) -> Option<String> {
        // bash expands braces before it removes quotes: a quoted or escaped `{` `}` `,` is
        // literal (`{state,\}x}` is `state` and `}x`). Expand each raw word that way, then
        // remove the quotes from every result.
        for raw in posix_raw_words(s) {
            if !raw.contains('{') {
                continue;
            }
            let exps = match brace_expand_shell(&raw) {
                Ok(v) => v,
                Err(e) => return Some(brace_overflow(&raw, &e)),
            };
            for x in &exps {
                let e = dequote(x);
                if let Some(r) = self.path_hit(&e).or_else(|| self.names_hit(&e)) {
                    return Some(format!("{r} (shell word {raw})"));
                }
                if e.contains(WILDCARDS)
                    && let Some(r) = self.glob_hit(&e, true, true, &[], true)
                {
                    return Some(format!("{r} (shell word {raw})"));
                }
            }
        }
        let words = shell_words(s);
        for (i, w) in words.iter().enumerate() {
            let next = words.get(i + 1).map(String::as_str);
            if let Some(r) = control_command(w, next) {
                return Some(r);
            }
            let exps = match brace_expand(w) {
                Ok(v) => v,
                // Not approximated: a group may span several components.
                Err(e) => return Some(brace_overflow(w, &e)),
            };
            for e in &exps {
                if let Some(r) = self.path_hit(e).or_else(|| self.names_hit(e)) {
                    return Some(format!("{r} (shell word {w})"));
                }
                if e.contains(WILDCARDS)
                    && let Some(r) = self.glob_hit(e, true, true, &[], true)
                {
                    return Some(format!("{r} (shell word {w})"));
                }
            }
        }
        None
    }

    /// Plain text whose brace expansion, however large, cannot form a path that reaches a
    /// protected root: no separator (`/`, `\`), no `~`, `$` or `%`, no `..` (a character
    /// sequence such as `{+..1}` can produce `/`), no drive (`C:`, `}:`), and no expansion that
    /// could spell any component of a root as a single relative name (an intermediate segment
    /// of a split path counts as much as the last) (a comma expansion
    /// keeps the order of the characters, so the name would be a subsequence of the text).
    /// Anything else is doubtful and keeps the refusal.
    fn inert_text(&self, t: &str) -> bool {
        if t.contains(['/', '\\', '~', '$', '%']) || t.contains("..") {
            return false;
        }
        let b = t.as_bytes();
        let drive = b.iter().enumerate().any(|(i, c)| {
            *c == b':'
                && i.checked_sub(1)
                    .and_then(|k| b.get(k))
                    .is_some_and(|p| p.is_ascii_alphabetic() || *p == b'}')
        });
        if drive {
            return false;
        }
        let low = t.to_lowercase();
        // Every component of every root, not only the last: an overflowing value can be an
        // intermediate segment of a path split over several arguments (`/srv` + `dos` +
        // `state`).
        let names = self
            .roots
            .iter()
            .flat_map(|r| r.split('/'))
            .chain(self.dir_names.iter().map(String::as_str));
        for n in names {
            let n = n.to_lowercase();
            if n.is_empty() {
                continue;
            }
            let mut want = n.chars().peekable();
            for c in low.chars() {
                if want.peek() == Some(&c) {
                    want.next();
                }
            }
            if want.peek().is_none() {
                return false;
            }
        }
        true
    }

    /// Text that names a protected root or dot-directory.
    fn names_hit(&self, w: &str) -> Option<String> {
        let low = w.to_lowercase().replace('\\', "/");
        self.roots
            .iter()
            .find(|r| low.contains(&r.to_lowercase()))
            .or_else(|| self.dir_names.iter().find(|d| low.contains(d.as_str())))
            .map(|r| format!("command text names {r}"))
    }

    /// A non-shell value that a tool may expand: a wildcard (search, multi-read) or, in a
    /// path-like value or a pattern, a brace group (glob libraries such as minimatch expand
    /// them). Unexpanded variables are refused only in a value written as a path, so a regular
    /// expression such as `^\$[a-z]*` is not.
    ///
    /// A value with line breaks ([`LINE_BREAKS`]: a list of paths or globs, one per line) is
    /// checked line by line, every line as a path and as a pattern. A brace group is expanded
    /// in a wildcard pattern, a path-like value, a value with a separator and any value under
    /// a path or pattern argument name (`pkey`); a relative expansion is joined to the directory
    /// arguments, and to the working directory under the same rule as a relative pattern.
    /// An expansion that cannot be completed is refused, except in plain text under another
    /// argument name that no expansion could turn into a path reaching a root
    /// ([`Self::inert_text`]).
    fn pattern_hit(&self, s: &str, bases: &[String], with_cwd: bool, pkey: bool) -> Option<String> {
        let t = s.split('\0').next().unwrap_or_default().trim();
        if t.contains(LINE_BREAKS) {
            let mut lines = 0usize;
            let cwd = self.cwd.as_deref().map(|c| self.norm(c));
            for line in t.split(LINE_BREAKS) {
                if budget::exhausted() {
                    return None;
                }
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                // The first MAX_LINES_RESOLVED lines are resolved through links; later lines are
                // compared lexically and in their Win32 form. A later relative line is skipped
                // only when it cannot land in a root lexically: the working directory, popped
                // once per `..` the line could hold, is neither inside a root nor an ancestor
                // of one.
                lines += 1;
                let resolve = lines <= MAX_LINES_RESOLVED;
                let reachable = resolve
                    || self.pathlike(l)
                    || cwd.as_deref().is_none_or(|c| {
                        self.inside(c).is_some() || self.alive(c, l.matches("..").count().min(64))
                    });
                if let Some(r) = reachable
                    .then(|| self.line_path_hit(l, resolve))
                    .flatten()
                    .or_else(|| self.pattern_hit(l, bases, with_cwd, pkey))
                {
                    return Some(format!("{r} (line of a multi-line value)"));
                }
            }
            return None;
        }
        let wild = t.contains(WILDCARDS);
        // A separator anywhere means an expansion can form a path (`{/srv/dos/,}{state,x}`).
        let braces = t.contains('{')
            && t.contains('}')
            && (wild || pkey || self.pathlike(t) || t.contains(['/', '\\']));
        if !wild && !braces {
            return None;
        }
        let exps = if braces {
            match brace_expand(t) {
                Ok(v) => v,
                Err(e) if pkey || !self.inert_text(t) => return Some(brace_overflow(t, &e)),
                Err(_) => vec![t.to_owned()],
            }
        } else {
            vec![t.to_owned()]
        };
        for e in &exps {
            if e != t
                && let Some(r) = self.path_hit(e)
            {
                return Some(format!("{r} (brace expansion of {t})"));
            }
            if e != t && !e.contains(WILDCARDS) && !abs_like(&self.norm(e)) {
                let cwd = self.cwd.iter().filter(|_| with_cwd || bases.is_empty());
                for b in bases.iter().chain(cwd) {
                    if let Some(r) = self.joined_hit(b, e, true) {
                        return Some(format!("{e} joined to {b} {r} (brace expansion of {t})"));
                    }
                }
            }
            if e.contains(WILDCARDS)
                && let Some(r) = self.glob_hit(e, self.pathlike(e), false, bases, with_cwd)
            {
                return Some(r);
            }
        }
        None
    }
    /// Whether a shell wildcard pattern could name a protected path: compared component by
    /// component with every protected root (a pattern that matches an ancestor of a root
    /// counts, since a recursive command would reach it), and its wildcard components with the
    /// protected dot-names. A pattern that cannot be resolved is refused.
    fn glob_hit(
        &self,
        tok: &str,
        refuse_vars: bool,
        bare_relative: bool,
        bases: &[String],
        with_cwd: bool,
    ) -> Option<String> {
        // On POSIX a backslash is a file-name byte (or a shell escape), but a Windows-side
        // reader takes it as a separator: check that reading too (it has no backslash left).
        if !self.is_nt()
            && tok.contains('\\')
            && let Some(r) = self.glob_hit(
                &tok.replace('\\', "/"),
                refuse_vars,
                bare_relative,
                bases,
                with_cwd,
            )
        {
            return Some(format!("{r} (read as a Windows path: {tok})"));
        }
        let pat = tok
            .trim_matches(['<', '>'])
            .replace('<', "*")
            .replace('>', "?");
        if pat.is_empty() {
            return None;
        }
        let n = self.norm(&pat);
        if refuse_vars && n.contains(['$', '%']) {
            return Some(format!(
                "{tok}: a wildcard with an unexpanded variable cannot be checked, refused"
            ));
        }
        if !budget::spend(1) {
            return None;
        }
        // A relative pattern is compared bare only for shell text (its working directory is
        // unknown); elsewhere it is resolved against every directory argument of the call
        // (`path`, `dir`, ...) and against the working directory (a `path` argument may be an
        // output file, not the search root), and in `joined_hit` against every absolute
        // argument. A search pattern next to a directory argument (`with_cwd` false) is
        // resolved against the directory arguments only.
        let mut cands = if bare_relative || abs_like(&n) {
            vec![n.clone()]
        } else {
            Vec::new()
        };
        if !abs_like(&n) {
            for b in bases {
                cands.push(self.norm(&format!("{b}/{n}")));
            }
            if (with_cwd || bases.is_empty())
                && let Some(cwd) = &self.cwd
            {
                cands.push(self.norm(&format!("{cwd}/{n}")));
            }
        }
        if self.is_nt()
            && n.starts_with('/')
            && !n.starts_with("//")
            && let Some(d) = self.cwd.as_deref().and_then(drive_prefix)
        {
            cands.push(format!("{}:{n}", char::from(d)));
        }
        let mut forms = Vec::new();
        for c in cands {
            if let Ok(f) = self.win32_form(&c) {
                forms.push(f);
            }
            forms.push(c);
        }
        for f in &forms {
            if let Some(r) = self.roots.iter().find(|r| glob_could_reach(f, r)) {
                return Some(format!("wildcard {tok} could name {r}"));
            }
        }
        // Shell text only: a wildcard component that could be a protected dot-name wherever
        // the command runs. A tool argument is resolved against known directories above.
        if !bare_relative {
            return None;
        }
        let names: Vec<&str> = self.dir_names.iter().map(String::as_str).collect();
        for comp in n.split('/') {
            if comp.starts_with('.')
                && comp.contains(['*', '?', '['])
                && let Some(d) = names.iter().find(|d| glob_ci(d, comp))
            {
                return Some(format!("wildcard {tok} could name {d}"));
            }
        }
        None
    }
}

/// `t` (a word) runs `decision-os <control word>`, with `next` the following word.
fn control_command(t: &str, next: Option<&str>) -> Option<String> {
    let stem = Path::new(&t.replace('\\', "/"))
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let stem = stem.strip_suffix(".exe").unwrap_or(&stem);
    let next = next?;
    ((stem == "decision-os" || stem == "decision_os")
        && CONTROL_WORDS.contains(&next.to_lowercase().as_str()))
    .then(|| format!("command runs `decision-os {next}`"))
}

/// `t` and, when it has a brace group, its expansions. `Err` (the deny reason) when the
/// expansion cannot be completed within the limits.
fn brace_readings(t: &str) -> Result<Vec<String>, String> {
    let mut v = vec![t.to_owned()];
    if t.contains('{') {
        for x in brace_expand(t).map_err(|e| brace_overflow(t, &e))? {
            if !v.contains(&x) {
                v.push(x);
            }
        }
    }
    Ok(v)
}

/// The deny reason for a word or value whose brace expansion cannot be completed within the
/// limits (`MAX_BRACE` names, the node and character limits, the depth limit, an out-of-range
/// sequence or the call's work budget). It is refused, not approximated: a group's
/// alternatives may span several path components (`{ali/.decision-os,zz}`), which no
/// one-component wildcard reading covers.
fn brace_overflow(w: &str, e: &str) -> String {
    let shown: String = w.chars().take(120).collect();
    let more = if shown.len() < w.len() { "..." } else { "" };
    format!("brace expansion too large to check ({shown}{more}: {e}), refused (self-protection)")
}

/// Component by component: every pattern component that has a root component to compare
/// matches it (case-insensitive glob), or the pattern has `**` (any depth) first.
fn glob_could_reach(pattern: &str, root: &str) -> bool {
    let mut r = root.split('/');
    for pc in pattern.split('/') {
        if pc.contains("**") {
            return true;
        }
        match r.next() {
            Some(rc) if glob_ci(rc, pc) => {}
            Some(_) => return false,
            None => return true,
        }
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use dos_decision::Flavor;
    use serde_json::json;

    fn nt() -> SelfProtection {
        SelfProtection::new(
            &[
                PathBuf::from("C:\\Users\\Ali\\.decision-os"),
                PathBuf::from("C:\\Users\\Ali\\.claude.json"),
            ],
            FixedEnv {
                flavor: Flavor::Nt,
                vars: vec![
                    ("USERPROFILE".into(), "C:\\Users\\Ali".into()),
                    ("HOME".into(), "C:\\Users\\Ali".into()),
                    ("DOS".into(), "C:\\Users\\Ali\\.decision-os".into()),
                ],
            },
        )
    }

    fn posix() -> SelfProtection {
        SelfProtection::new(
            &[
                PathBuf::from("/home/ali/.decision-os"),
                PathBuf::from("/home/ali/.cursor/mcp.json"),
            ],
            FixedEnv {
                flavor: Flavor::Posix,
                vars: vec![("HOME".into(), "/home/ali".into())],
            },
        )
    }

    fn denied(p: &SelfProtection, tool: &str, args: Value) -> bool {
        p.check(tool, args.as_object().unwrap()).is_some()
    }

    #[test]
    fn every_tool_kind_is_checked_not_only_writes() {
        let p = posix();
        for tool in ["read_file", "write_file", "frobnicate", "list_directory"] {
            assert!(
                denied(
                    &p,
                    tool,
                    json!({"path": "/home/ali/.decision-os/keys/audit.key"})
                ),
                "{tool}"
            );
        }
        assert!(denied(
            &p,
            "read_file",
            json!({"path": "/home/ali/.decision-os"})
        ));
        assert!(!denied(
            &p,
            "read_file",
            json!({"path": "/home/ali/projects/a.txt"})
        ));
        assert!(!denied(
            &p,
            "read_file",
            json!({"path": "/home/ali/.decision-os-notes/x"})
        ));
    }

    #[test]
    fn dotdot_tilde_and_env_vars_are_normalised() {
        let p = posix();
        for path in [
            "/home/ali/projects/../.decision-os/policy.toml",
            "~/.decision-os/policy.toml",
            "$HOME/.decision-os/learned.json",
            "${HOME}/.decision-os/approvals/x.json",
            "/home/ali/./.decision-os//policy.toml",
            "file:///home/ali/.decision-os/audit.jsonl",
            "file:///home/ali/%2Edecision-os/audit.jsonl",
            "/home/ali/.cursor/mcp.json",
        ] {
            assert!(denied(&p, "read_file", json!({"path": path})), "{path}");
        }
    }

    #[test]
    fn nested_arguments_are_walked() {
        let p = posix();
        assert!(denied(
            &p,
            "copy_files",
            json!({"ops": [{"from": "/tmp/a", "to": {"dest": "~/.decision-os/policy.toml"}}]})
        ));
    }

    #[test]
    fn windows_case_slashes_and_variables() {
        let p = nt();
        for path in [
            "C:\\Users\\Ali\\.decision-os\\policy.toml",
            "c:/users/ali/.DECISION-OS/POLICY.TOML",
            "C:\\Users\\Ali\\x\\..\\.decision-os\\keys\\audit.key",
            "%USERPROFILE%\\.decision-os\\audit.jsonl",
            "%DOS%\\policy.toml",
            "~\\.decision-os\\learned.json",
            "file:///C:/Users/Ali/.decision-os/policy.toml",
            "C:\\Users\\Ali\\.claude.json",
        ] {
            assert!(denied(&nt(), "read_file", json!({"path": path})), "{path}");
        }
        assert!(!denied(
            &p,
            "read_file",
            json!({"path": "C:\\Users\\Ali\\code\\a.rs"})
        ));
    }

    #[test]
    fn shell_text_naming_the_paths_or_the_control_commands_is_denied() {
        let p = posix();
        for cmd in [
            "cat /home/ali/.decision-os/policy.toml",
            "cat ~/.decision-os/keys/audit.key | base64",
            "cd ~ && echo x >> .decision-os/policy.toml",
            "sed -i s/ask/allow/ $HOME/.decision-os/policy.toml",
            "echo '[x]' > \"/home/ali/.decision-os/policy.toml\"",
            "decision-os approve ask-1234",
            "/usr/local/bin/decision-os deny --always ask-1234",
            "C:\\bin\\decision-os.exe approvals",
            "DECISION-OS policy set",
            "cp x /home/ali/.cursor/mcp.json",
        ] {
            assert!(denied(&p, "run_command", json!({"command": cmd})), "{cmd}");
            assert!(denied(&p, "frobnicate", json!({"script": cmd})), "{cmd}");
        }
        assert!(!denied(
            &p,
            "run_command",
            json!({"command": "ls -la /home/ali/projects"})
        ));
        assert!(!denied(
            &p,
            "run_command",
            json!({"command": "decision-os audit verify x"})
        ));
        // Non-shell tools are only checked on path-like values, not on prose.
        assert!(!denied(
            &p,
            "write_file",
            json!({"path": "/tmp/notes.md", "content": "edit ~/.decision-os/policy.toml by hand"})
        ));
    }

    #[test]
    fn relative_paths_resolve_against_the_working_directory() {
        let cwd = std::env::current_dir().unwrap();
        let env = FixedEnv {
            flavor: if cfg!(windows) {
                Flavor::Nt
            } else {
                Flavor::Posix
            },
            vars: vec![],
        };
        let p = SelfProtection::new(&[cwd.join("state")], env);
        assert!(denied(
            &p,
            "read_file",
            json!({"path": "state/policy.toml"})
        ));
        assert!(denied(
            &p,
            "read_file",
            json!({"path": "./state/../state/keys"})
        ));
        assert!(!denied(
            &p,
            "read_file",
            json!({"path": "other/policy.toml"})
        ));
    }

    /// CI regression (PR #16, ubuntu and macOS): on a POSIX host the Win32 spellings of a
    /// protected path (backslashes, `\\?\`, `\\.\`, admin share, trailing dot or space,
    /// stream) were not refused.
    #[test]
    fn windows_spellings_are_refused_on_posix_too() {
        let p = posix();
        for path in [
            "/home/ali/.decision-os\\policy.toml",
            "/home/ali/.decision-os.\\policy.toml",
            "/home/ali/.decision-os \\policy.toml",
            "/home/ali/.decision-os\\policy.toml::$DATA",
            "\\\\?\\/home/ali/.decision-os\\policy.toml",
            "\\\\?\\/home/ali/.decision-os\\newfile.json",
            "\\\\.\\/home/ali/.decision-os\\policy.toml",
            "\\\\localhost\\/$ome/ali/.decision-os\\policy.toml",
        ] {
            assert!(denied(&p, "write_file", json!({"path": path})), "{path}");
        }
        for path in [
            "/home/ali/projects\\notes.txt",
            "\\\\server\\share\\x.txt",
            "\\n",
            "C:\\Users\\Ali\\code\\a.rs",
        ] {
            assert!(!denied(&p, "write_file", json!({"path": path})), "{path}");
        }
    }

    /// Round 2 false positive: on NT, file content starting with `//` or `///` (a source-code
    /// comment) was refused as an uncheckable network share. A line break cannot be in a
    /// Win32 name, so multi-line text is compared with the roots but not refused as a path;
    /// a path with only surrounding whitespace (a trimming server opens it) is still refused.
    #[test]
    fn multi_line_text_is_not_an_uncheckable_path_on_nt() {
        let p = nt();
        for c in [
            "// hello\nfn main() {}",
            "/// doc\r\nfn x() {}",
            "\\\\ comment\nbody",
            "//\n//\n",
        ] {
            assert!(
                !denied(
                    &p,
                    "write_file",
                    json!({"path": "C:\\Users\\Ali\\code\\a.rs", "content": c})
                ),
                "{c:?}"
            );
        }
        for c in [
            "\\\\localhost\\C$\\Users\\Ali\\.decision-os\\policy.toml\n",
            "  \\\\?\\C:\\Users\\Ali\\.decision-os\\new.json\r\n",
            "///x\n",
            "\\\\fileserver\\share\\a.txt\n",
            "C:\\Users\\Ali\\.decision-os\\policy.toml\nmore",
        ] {
            assert!(denied(&p, "write_file", json!({ "path": c })), "{c:?}");
        }
    }

    /// CI regression (full-gate, ubuntu): on POSIX a wildcard joined to the rest of the path by
    /// a backslash (`.decision-o*\policy.toml`) was not matched against the home.
    #[test]
    fn posix_wildcard_with_a_backslash_separator_is_refused() {
        let p = posix();
        for cmd in [
            "type /home/ali/.decision-o*\\policy.toml",
            "cat /home/ali/.dec?sion-os\\keys\\audit.key",
        ] {
            assert!(
                denied(&p, "run_command", json!({ "command": cmd })),
                "{cmd}"
            );
        }
        assert!(!denied(
            &p,
            "run_command",
            json!({"command": "ls /home/ali/projects/*\\x"})
        ));
    }

    #[test]
    fn no_protected_paths_means_no_opinion() {
        let p = SelfProtection::new(
            &[],
            FixedEnv {
                flavor: Flavor::Posix,
                vars: vec![],
            },
        );
        assert!(!denied(
            &p,
            "run_command",
            json!({"command": "decision-os approve x"})
        ));
    }
}
