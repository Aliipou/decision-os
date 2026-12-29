//! Agent mode on Windows (design/os-boundary.md, "Agent mode", per-platform table): the agent
//! runs at **Low integrity**. No `unsafe` and no Win32 bindings: Windows starts a process at
//! the lower of its parent's integrity level and its executable file's mandatory label, so
//! the gate copies the agent's executable into a fresh directory, labels the copy Low with the
//! in-box `icacls.exe`, checks the label, and starts the copy. Every child the agent starts
//! inherits Low.
//!
//! What Low enforces (kernel mandatory integrity control, no-write-up): the agent cannot
//! write, delete or rename any object labelled Medium or above, which is every file and
//! registry key without an explicit label (the gate's home: policy, keys, approvals, audit
//! log; the user's profile; HKCU), and cannot open a Medium process for memory read/write,
//! code injection or termination (process objects are no-read-up and no-write-up).
//!
//! What it does NOT enforce: reading files the user can read (no-read-up is not set on
//! files), the network (Low has full network access), and the user's own credentials stores
//! that are readable. The gate refuses an egress configuration here, so nobody believes the
//! network is confined. The workdir and the extra write roots are labelled Low (inheritable)
//! so the agent can work in them; a protected path that already carries a Low label refuses.

use super::{AgentBoundary, AgentRun, BoundaryError};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Passed through from the gate's environment: what Windows programs need to run, and where
/// the user's (readable, not writable) profile is. No secrets: the rest is cleared.
const PASS_ENV: &[&str] = &[
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ComSpec",
    "PATHEXT",
    "PATH",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
    "COMPUTERNAME",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "CommonProgramFiles",
    "TERM",
    "LANG",
];

const LOW_LABEL: &str = "Low Mandatory Level";

fn cfg_err(m: impl Into<String>) -> BoundaryError {
    BoundaryError::Config(m.into())
}

/// `\\?\C:\x` -> `C:\x` (icacls and most programs do not take verbatim paths); UNC stays.
fn plain(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

fn canon(p: &Path) -> Result<PathBuf, BoundaryError> {
    std::fs::canonicalize(p)
        .map(|c| plain(&c))
        .map_err(|e| cfg_err(format!("{}: {e}", p.display())))
}

/// Canonical form of a path that may not exist: the longest existing ancestor plus the rest.
fn canon_lenient(p: &Path) -> Result<PathBuf, BoundaryError> {
    let mut tail = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            return Ok(tail
                .iter()
                .rev()
                .fold(plain(&c), |acc: PathBuf, n| acc.join(n)));
        }
        match (cur.file_name(), cur.parent()) {
            (Some(n), Some(up)) => {
                tail.push(n.to_owned());
                cur = up;
            }
            _ => return Err(cfg_err(format!("{}: cannot resolve", p.display()))),
        }
    }
}

fn icacls() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join("icacls.exe")
}

/// Runs icacls with `args`; its stdout, or a refusal.
fn run_icacls(args: &[&std::ffi::OsStr]) -> Result<String, BoundaryError> {
    let out = Command::new(icacls())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| cfg_err(format!("icacls: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        return Err(cfg_err(format!(
            "icacls {:?} failed ({}): {} {}",
            args,
            out.status,
            text.trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(text)
}

/// True if `p`'s security descriptor carries a Low mandatory label.
fn has_low_label(p: &Path) -> Result<bool, BoundaryError> {
    Ok(run_icacls(&[p.as_os_str()])?.contains(LOW_LABEL))
}

fn set_low(p: &Path, inherit: bool) -> Result<(), BoundaryError> {
    let level = if inherit { "(OI)(CI)L" } else { "L" };
    run_icacls(&[
        p.as_os_str(),
        std::ffi::OsStr::new("/setintegritylevel"),
        std::ffi::OsStr::new(level),
    ])?;
    if !has_low_label(p)? {
        return Err(cfg_err(format!(
            "{}: the Low label did not take effect",
            p.display()
        )));
    }
    Ok(())
}

pub(super) fn launch(
    b: &AgentBoundary,
    prog: &Path,
    args: &[String],
) -> Result<AgentRun, BoundaryError> {
    if !b.egress.is_empty() {
        return Err(BoundaryError::Unsupported(
            "network confinement is not available on Windows (a Low integrity process has \
             full network access); remove the egress configuration or use Linux"
                .into(),
        ));
    }
    if !prog.is_absolute() {
        return Err(cfg_err(format!(
            "the agent program must be an absolute path: {}",
            prog.display()
        )));
    }
    let prog = canon(prog)?;
    let is_exe = prog
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe || !prog.is_file() {
        return Err(cfg_err(format!(
            "the agent program must be an .exe file (a Low-labelled copy is what runs): {}",
            prog.display()
        )));
    }
    let workdir = canon(&b.workdir)?;
    if !workdir.is_dir() {
        return Err(cfg_err(format!(
            "workdir {} is not a directory",
            workdir.display()
        )));
    }
    let mut write = vec![workdir.clone()];
    for p in &b.write {
        write.push(canon(p)?);
    }
    for p in &b.protected {
        let p = canon_lenient(p)?;
        let low = |a: &Path| a.to_string_lossy().to_lowercase();
        for r in &write {
            let (rl, pl) = (low(r), low(&p));
            if Path::new(&rl).starts_with(&pl) || Path::new(&pl).starts_with(&rl) {
                return Err(cfg_err(format!(
                    "protected path {} overlaps the writable path {}",
                    p.display(),
                    r.display()
                )));
            }
        }
        if p.exists() && has_low_label(&p)? {
            return Err(cfg_err(format!(
                "protected path {} carries a Low integrity label: a Low agent could write it",
                p.display()
            )));
        }
    }
    for r in &write {
        set_low(r, true)?;
    }
    static N: AtomicUsize = AtomicUsize::new(0);
    let scratch = std::env::temp_dir().join(format!(
        "dos-agent-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch)
        .map_err(|e| cfg_err(format!("{}: {e}", scratch.display())))?;
    let cleanup = |e: BoundaryError| {
        let _ = std::fs::remove_dir_all(&scratch);
        e
    };
    let name = prog.file_name().unwrap_or_else(|| "agent.exe".as_ref());
    let copy = scratch.join(name);
    std::fs::copy(&prog, &copy)
        .map_err(|e| cleanup(cfg_err(format!("copy {}: {e}", prog.display()))))?;
    set_low(&copy, false).map_err(cleanup)?;
    let tmp = scratch.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| cleanup(cfg_err(format!("tmp: {e}"))))?;
    set_low(&tmp, true).map_err(cleanup)?;
    let mut cmd = Command::new(&copy);
    cmd.args(args).env_clear();
    for k in PASS_ENV {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("TEMP", &tmp)
        .env("TMP", &tmp)
        .envs(b.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&workdir);
    if b.piped {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let child = cmd
        .spawn()
        .map_err(|e| cleanup(BoundaryError::Spawn(format!("{}: {e}", copy.display()))))?;
    Ok(AgentRun {
        child,
        landlock_abi: 0,
        enforced: "Windows: Low integrity (no writes to Medium objects: gate home, policy, \
                   keys, audit log, user profile, HKCU; no memory access to or termination of \
                   Medium processes); NOT enforced: reading user-readable files, network"
            .into(),
        scratch: Some(scratch),
    })
}
