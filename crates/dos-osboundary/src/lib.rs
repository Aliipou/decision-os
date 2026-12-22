//! The OS boundary (theory gap B5): every tool process the gateway starts runs under
//! a lower-privilege identity, so the protected files (policy, audit, keys, the gateway
//! binary and its config) are not writable by it, whatever its arguments say.
//!
//! - Windows: a restricted token (Administrators deny-only, every privilege but
//!   `SeChangeNotify` removed) at Low integrity. Protected roots get an explicit
//!   Medium "no write up" label; writable roots get a Low label.
//! - Linux: a separate uid/gid when one is configured, else a landlock ruleset that
//!   allows writes only beneath the writable roots.
//!
//! Design: `design/os-boundary.md`.
#![deny(unsafe_code)]

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

#[cfg(windows)]
mod win;

/// What the child may not write, and where it may.
#[derive(Clone, Debug, Default)]
pub struct Boundary {
    /// Files or directories the child must never write.
    pub protected: Vec<PathBuf>,
    /// Directories the child may write (Windows: labelled Low; Linux: landlock rules).
    pub writable: Vec<PathBuf>,
    /// Unix only: run the child as this `(uid, gid)` (needs a privileged gateway).
    pub run_as: Option<(u32, u32)>,
}

/// A started tool process with piped stdin/stdout and the gateway's stderr.
pub struct Sandboxed {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    imp: Imp,
}

enum Imp {
    Std(Child),
    #[cfg(windows)]
    Win(win::Proc),
}

/// Canonical form of `p`, also when its tail does not exist yet (the longest existing
/// ancestor is canonicalised and the rest appended).
fn canon(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(mut c) = std::fs::canonicalize(cur) {
            c.extend(rest.iter().rev());
            return c;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(n), Some(up)) => {
                rest.push(n);
                cur = up;
            }
            _ => return p.to_path_buf(),
        }
    }
}

impl Boundary {
    /// Refuses a configuration where a protected root and a writable root overlap
    /// (either inside the other): the child could then write a protected file.
    pub fn check(&self) -> io::Result<()> {
        for p in &self.protected {
            let p = canon(p);
            for w in &self.writable {
                let w = canon(w);
                if p.starts_with(&w) || w.starts_with(&p) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "os boundary: protected {} overlaps writable {}",
                            p.display(),
                            w.display()
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Checks the configuration and applies the OS labels (Windows). Run once before
    /// the first spawn. Protected roots that do not exist yet are skipped.
    pub fn prepare(&self) -> io::Result<()> {
        self.check()?;
        #[cfg(windows)]
        {
            for p in self.protected.iter().filter(|p| p.exists()) {
                win::label(p, win::Label::MediumNoWriteUp)?;
            }
            for w in &self.writable {
                std::fs::create_dir_all(w)?;
                win::label(w, win::Label::Low)?;
            }
        }
        Ok(())
    }

    /// Starts `prog args` inside the boundary. Every failure refuses (no fallback to
    /// an unrestricted child).
    pub fn spawn(&self, prog: &str, args: &[String]) -> io::Result<Sandboxed> {
        self.check()?;
        #[cfg(windows)]
        {
            let (p, stdin, stdout) = win::spawn_low(prog, args)?;
            Ok(Sandboxed {
                stdin: Some(stdin),
                stdout: Some(stdout),
                imp: Imp::Win(p),
            })
        }
        #[cfg(unix)]
        {
            let mut cmd = command(prog, args);
            if let Some((uid, gid)) = self.run_as {
                use std::os::unix::process::CommandExt;
                cmd.uid(uid).gid(gid);
                return wrap(cmd.spawn()?);
            }
            #[cfg(target_os = "linux")]
            {
                wrap(landlocked(&self.writable, cmd)?)
            }
            #[cfg(not(target_os = "linux"))]
            {
                drop(cmd);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "os boundary: no run_as uid configured and no landlock on this OS",
                ))
            }
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (prog, args);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "os boundary: unsupported OS",
            ))
        }
    }
}

fn command(prog: &str, args: &[String]) -> Command {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    cmd
}

fn wrap(mut c: Child) -> io::Result<Sandboxed> {
    let stdin = c.stdin.take().map(owned_file);
    let stdout = c.stdout.take().map(owned_file);
    Ok(Sandboxed {
        stdin,
        stdout,
        imp: Imp::Std(c),
    })
}

#[cfg(windows)]
fn owned_file<T: Into<std::os::windows::io::OwnedHandle>>(t: T) -> File {
    File::from(t.into())
}
#[cfg(unix)]
fn owned_file<T: Into<std::os::fd::OwnedFd>>(t: T) -> File {
    File::from(t.into())
}

/// Starts `prog args` with no boundary (the caller did not configure one).
pub fn spawn_plain(prog: &str, args: &[String]) -> io::Result<Sandboxed> {
    wrap(command(prog, args).spawn()?)
}

/// Linux: landlock is per thread and inherited by children, so the ruleset is applied
/// on a throwaway thread that then spawns the child; the gateway itself stays free.
#[cfg(target_os = "linux")]
fn landlocked(writable: &[PathBuf], mut cmd: Command) -> io::Result<Child> {
    use landlock::{
        ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
        path_beneath_rules,
    };
    let mut allowed: Vec<PathBuf> = writable.to_vec();
    allowed.push(PathBuf::from("/dev"));
    std::thread::scope(|s| {
        s.spawn(move || -> io::Result<Child> {
            let abi = ABI::V3;
            let status = Ruleset::default()
                .handle_access(AccessFs::from_write(abi))
                .map_err(io::Error::other)?
                .create()
                .map_err(io::Error::other)?
                .add_rules(path_beneath_rules(&allowed, AccessFs::from_write(abi)))
                .map_err(io::Error::other)?
                .restrict_self()
                .map_err(io::Error::other)?;
            if matches!(status.ruleset, RulesetStatus::NotEnforced) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "os boundary: landlock is not enforced by this kernel",
                ));
            }
            cmd.spawn()
        })
        .join()
        .map_err(|_| io::Error::other("os boundary: sandbox thread failed"))?
    })
}

impl Sandboxed {
    /// The exit code if the process has exited (a signal death is 1).
    pub fn try_wait(&mut self) -> io::Result<Option<i32>> {
        match &mut self.imp {
            Imp::Std(c) => Ok(c.try_wait()?.map(|s| s.code().unwrap_or(1))),
            #[cfg(windows)]
            Imp::Win(p) => p.wait(0),
        }
    }

    pub fn wait(&mut self) -> io::Result<i32> {
        match &mut self.imp {
            Imp::Std(c) => Ok(c.wait()?.code().unwrap_or(1)),
            #[cfg(windows)]
            Imp::Win(p) => p
                .wait(u32::MAX)?
                .ok_or_else(|| io::Error::other("wait timed out")),
        }
    }

    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.imp {
            Imp::Std(c) => c.kill(),
            #[cfg(windows)]
            Imp::Win(p) => p.kill(),
        }
    }
}
