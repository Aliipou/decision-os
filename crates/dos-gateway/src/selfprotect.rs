//! Self-protection: a built-in guardrail that no policy rule, learned choice, approval or
//! observe mode can lift. A tool call whose arguments name the gateway's own state (policy,
//! learned choices, approvals, keys, audit log and anchor, backups) or the client config files
//! the installer wraps is denied, for every tool kind and not only writes. Reading the signing
//! key or the policy is as much an attack on the verifier as writing it.
//!
//! Paths are compared after the policy engine's own normalisation (`~`, `$VAR`, `..`, case
//! folding on Windows, `file://`). Shell-like tools are also checked on their command text.
//! Honest limit (docs/SELF-PROTECTION.md): this governs calls that pass through the gateway;
//! a process outside it running as the same user can still edit the files. The real boundary
//! is OS permissions.

use std::path::{Path, PathBuf};

use dos_decision::path::is_pathlike;
use dos_decision::{FixedEnv, normalize_path};
use serde_json::{Map, Value};

const MAX_LEAF: usize = 8192;
const MAX_DEPTH: usize = 32;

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

    fn add_root(&mut self, text: &str) {
        let n = self.norm(text);
        if !n.is_empty() && !self.roots.contains(&n) {
            self.roots.push(n);
        }
    }

    /// The engine's normalisation plus the Windows forms of a `file:` URI.
    fn norm(&self, s: &str) -> String {
        let mut t = s.to_owned();
        if let Some(rest) = s.strip_prefix("file:") {
            let rest = percent_decode(rest);
            let rest = rest.trim_start_matches('/');
            t = if rest.as_bytes().get(1) == Some(&b':') {
                rest.to_owned()
            } else {
                format!("/{rest}")
            };
        }
        normalize_path(&t, &self.env)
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
    /// directory), falls inside a protected root.
    fn path_hit(&self, s: &str) -> Option<String> {
        if s.is_empty() || s.len() > MAX_LEAF || s.contains('\0') {
            return None;
        }
        let mut cands = Vec::new();
        if is_pathlike(s) || s.starts_with('$') || s.starts_with('%') {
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
        cands
            .iter()
            .find_map(|c| self.inside(c).map(|r| format!("{s} is inside {r}")))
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
        for (k, v) in args {
            let key_shell = SHELL_KEYS.contains(&k.to_lowercase().as_str());
            if let Some(r) = self.walk(v, shell || key_shell, 0) {
                return Some(r);
            }
        }
        None
    }

    fn walk(&self, v: &Value, shell: bool, depth: usize) -> Option<String> {
        if depth > MAX_DEPTH {
            return Some("arguments nested too deeply to check".into());
        }
        match v {
            Value::String(s) => self.leaf(s, shell),
            Value::Array(a) => a.iter().find_map(|x| self.walk(x, shell, depth + 1)),
            Value::Object(m) => m.iter().find_map(|(k, x)| {
                let ks = shell || SHELL_KEYS.contains(&k.to_lowercase().as_str());
                self.walk(x, ks, depth + 1)
            }),
            _ => None,
        }
    }

    fn leaf(&self, s: &str, shell: bool) -> Option<String> {
        if let Some(r) = self.path_hit(s) {
            return Some(r);
        }
        if !shell {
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
        None
    }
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
