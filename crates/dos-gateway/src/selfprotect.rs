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

const MAX_DEPTH: usize = 32;
/// Most (absolute, relative) argument pairs joined and checked per call; more is refused.
const MAX_PAIRS: usize = 4096;
/// Most bytes normalised while joining argument pairs per call; more is refused.
const MAX_JOIN_BYTES: usize = 64 << 20;
/// Characters a shell, a glob library or Win32 `FindFirstFile` reads as wildcards.
const WILDCARDS: [char; 5] = ['*', '?', '[', '<', '>'];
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

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = |k: usize| {
            b.get(k)
                .and_then(|x| char::from(*x).to_digit(16))
                .and_then(|d| u8::try_from(d).ok())
        };
        match (c, hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push(h * 16 + l);
                i += 3;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl SelfProtection {
    /// `paths`: everything that must stay out of the agent's reach.
    pub fn new(paths: &[PathBuf], env: FixedEnv) -> Self {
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

    /// The engine's normalisation, with a `file:` URI read as URL parsers read it first.
    fn norm(&self, s: &str) -> String {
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
        let rest = s.get(5..).unwrap_or_default();
        let rest = rest
            .find(['?', '#'])
            .and_then(|i| rest.get(..i))
            .unwrap_or(rest);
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
        let path = percent_decode(path);
        // `/C:/x` is the drive path `C:/x`.
        let path = match path.as_bytes() {
            [b'/' | b'\\', d, b':', ..] if d.is_ascii_alphabetic() => {
                path.get(1..).unwrap_or_default().to_owned()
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
        if s.is_empty() {
            return None;
        }
        // No OS opens a name with NUL in it, but a C-string server opens what precedes it.
        if let Some((head, _)) = s.split_once('\0') {
            return self.path_hit(head);
        }
        // A server that trims its argument opens the trimmed path: check that spelling too.
        let t = s.trim();
        if t.len() != s.len()
            && let Some(r) = self.path_hit(t)
        {
            return Some(r);
        }
        let mut cands = Vec::new();
        let pathlike = self.pathlike(s);
        // Win32 names cannot hold a line break, so on NT a value with one inside is text (file
        // content such as a `// comment`), never a path Windows opens: it is still compared
        // with the protected roots, but not refused for being an uncheckable path.
        let text = self.is_nt() && t.contains(['\n', '\r']);
        let strict = pathlike && !text;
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
            if let Ok(c) = std::fs::canonicalize(self.expand_only(s)) {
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
            if let Some(r) = self.resolved(&form).and_then(|x| self.inside(&x)) {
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
        let n = self.norm(&s.replace('\\', "/"));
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

    /// A path split over arguments (a directory in one, a relative name in another): every
    /// relative single-line string is joined to every absolute one and checked. Too many
    /// pairs, or too many bytes to normalise, is refused rather than skipped.
    fn split_path_hit(&self, strings: &[&str]) -> Option<String> {
        let mut abs: Vec<String> = Vec::new();
        let mut rel: Vec<&str> = Vec::new();
        for s in strings {
            let t = s.split('\0').next().unwrap_or_default().trim();
            if t.is_empty() || t.contains(['\n', '\r']) {
                continue;
            }
            let n = self.norm(t);
            if abs_like(&n) {
                if !abs.contains(&n) {
                    abs.push(n);
                }
            } else if !rel.contains(&t) {
                rel.push(t);
            }
        }
        if abs.is_empty() || rel.is_empty() {
            return None;
        }
        let pairs = abs.len().saturating_mul(rel.len());
        let bytes = rel
            .len()
            .saturating_mul(abs.iter().map(String::len).sum::<usize>())
            .saturating_add(abs.len().saturating_mul(rel.iter().map(|r| r.len()).sum()));
        if pairs > MAX_PAIRS || bytes > MAX_JOIN_BYTES {
            return Some(format!(
                "{pairs} directory/name argument pairs ({bytes} bytes) are too many to check, refused (self-protection)"
            ));
        }
        for a in &abs {
            for r in &rel {
                if let Some(hit) = self.joined_hit(a, r) {
                    return Some(format!("{r} joined to {a} {hit}"));
                }
            }
        }
        None
    }

    /// Whether `base/rel` lands inside a protected root (lexically, in its Win32 form, or
    /// with links resolved). Never refuses for being uncheckable: one side is only a guess.
    fn joined_hit(&self, base: &str, rel: &str) -> Option<String> {
        if rel.contains(WILDCARDS)
            && let Some(r) = self.glob_hit(&format!("{base}/{rel}"), false, false)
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
                if f.matches('/').count() <= MAX_COMPONENTS
                    && let Some(r) = self.resolved(f).and_then(|x| self.inside(&x))
                {
                    return Some(format!("resolves inside {r}"));
                }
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
            if let Ok(c) = std::fs::canonicalize(&base) {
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

    /// Why `tool` with `args` must be denied, or `None`.
    pub fn check(&self, tool: &str, args: &Map<String, Value>) -> Option<String> {
        if self.roots.is_empty() {
            return None;
        }
        let shell = dos_decision::tool_tokens(tool)
            .iter()
            .any(|t| SHELL_WORDS.contains(&t.as_str()));
        let mut strings: Vec<&str> = Vec::new();
        for (k, v) in args {
            // Keys are checked like values: a multi-file tool may be keyed by path.
            if let Some(r) = self.leaf(k, shell) {
                return Some(r);
            }
            strings.push(k);
            let key_shell = SHELL_KEYS.contains(&k.to_lowercase().as_str());
            if let Some(r) = self.walk(v, shell || key_shell, 0, &mut strings) {
                return Some(r);
            }
        }
        self.split_path_hit(&strings)
    }

    /// Checks every string (object keys and values) and collects them for the split-path
    /// check.
    fn walk<'a>(
        &self,
        v: &'a Value,
        shell: bool,
        depth: usize,
        strings: &mut Vec<&'a str>,
    ) -> Option<String> {
        if depth > MAX_DEPTH {
            return Some("arguments nested too deeply to check".into());
        }
        match v {
            Value::String(s) => {
                strings.push(s);
                self.leaf(s, shell)
            }
            Value::Array(a) => a
                .iter()
                .find_map(|x| self.walk(x, shell, depth + 1, strings)),
            Value::Object(m) => m.iter().find_map(|(k, x)| {
                if let Some(r) = self.leaf(k, shell) {
                    return Some(r);
                }
                strings.push(k);
                let ks = shell || SHELL_KEYS.contains(&k.to_lowercase().as_str());
                self.walk(x, ks, depth + 1, strings)
            }),
            _ => None,
        }
    }

    fn leaf(&self, s: &str, shell: bool) -> Option<String> {
        if let Some(r) = self.path_hit(s) {
            return Some(r);
        }
        if !shell {
            // Any tool may expand a wildcard (search, multi-read): a single-line value with
            // one is checked as a pattern. Unexpanded variables are refused only in a value
            // written as a path, so a regular expression such as `^\$[a-z]*` is not.
            let t = s.split('\0').next().unwrap_or_default().trim();
            if !t.contains(['\n', '\r']) && t.contains(WILDCARDS) {
                return self.glob_hit(t, self.pathlike(t), false);
            }
            return None;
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
            let stem = Path::new(&t.replace('\\', "/"))
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let stem = stem.strip_suffix(".exe").unwrap_or(&stem);
            if (stem == "decision-os" || stem == "decision_os")
                && let Some(next) = tokens.get(i + 1)
                && CONTROL_WORDS.contains(&next.to_lowercase().as_str())
            {
                return Some(format!("command runs `decision-os {next}`"));
            }
        }
        // Wildcard tokens; `<` and `>` stay in the token because cmd also reads them as
        // wildcards (DOS_STAR, DOS_QM).
        s.split(|c: char| c.is_whitespace() || "\"'`;|&()=,{}".contains(c))
            .filter(|t| t.contains(WILDCARDS))
            .find_map(|t| self.glob_hit(t, true, true))
    }

    /// Whether a shell wildcard pattern could name a protected path: compared component by
    /// component with every protected root (a pattern that matches an ancestor of a root
    /// counts, since a recursive command would reach it), and its wildcard components with the
    /// protected dot-names. A pattern that cannot be resolved is refused.
    fn glob_hit(&self, tok: &str, refuse_vars: bool, bare_relative: bool) -> Option<String> {
        // On POSIX a backslash is a file-name byte (or a shell escape), but a Windows-side
        // reader takes it as a separator: check that reading too (it has no backslash left).
        if !self.is_nt()
            && tok.contains('\\')
            && let Some(r) = self.glob_hit(&tok.replace('\\', "/"), refuse_vars, bare_relative)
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
        // A relative pattern is compared bare only for shell text (its working directory is
        // unknown); elsewhere it is resolved against the working directory and, in
        // `joined_hit`, against the call's absolute arguments.
        let mut cands = if bare_relative || abs_like(&n) {
            vec![n.clone()]
        } else {
            Vec::new()
        };
        if !abs_like(&n)
            && let Some(cwd) = &self.cwd
        {
            cands.push(self.norm(&format!("{cwd}/{n}")));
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
