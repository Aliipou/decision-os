//! The OS boundary for tool processes (MEDIATION-01). Design: `design/os-boundary.md`.
//!
//! On Linux x86_64 a tool runs in a new network namespace, a Landlock domain (fs ABI >= 3
//! required; TCP and scopes when the kernel has them), under a seccomp-bpf allowlist, as a
//! separate uid/gid, with a cleared environment. All of it is set up on a throwaway thread
//! (these are per-thread and inherited by children), through safe wrappers: no `unsafe`.
//! Every failure refuses. Elsewhere `spawn` refuses with [`BoundaryError::Unsupported`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Child;

/// Why the boundary refused to start a tool. No tool process exists after any of these.
#[derive(Debug)]
pub enum BoundaryError {
    /// Not Linux, or not x86_64: strict mode is unavailable here.
    Unsupported(String),
    /// A configuration the boundary cannot enforce (missing path, overlap, bad uid).
    Config(String),
    Landlock(String),
    Seccomp(String),
    Netns(String),
    /// An inheritable file descriptor of the gateway would leak into the tool.
    InheritableFd(String),
    /// The child could not be started (includes a failed uid/gid drop).
    Spawn(String),
}

impl fmt::Display for BoundaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(m) => write!(f, "OS boundary unsupported: {m}"),
            Self::Config(m) => write!(f, "OS boundary configuration refused: {m}"),
            Self::Landlock(m) => write!(f, "Landlock refused: {m}"),
            Self::Seccomp(m) => write!(f, "seccomp refused: {m}"),
            Self::Netns(m) => write!(f, "network namespace refused: {m}"),
            Self::InheritableFd(m) => write!(f, "inheritable descriptor refused: {m}"),
            Self::Spawn(m) => write!(f, "confined spawn failed: {m}"),
        }
    }
}

impl std::error::Error for BoundaryError {}

/// A tool process running inside the boundary, with piped stdin, stdout and stderr.
pub struct Confined {
    pub child: Child,
    /// The Landlock ABI the kernel enforced.
    pub landlock_abi: i32,
    /// The uid the tool runs as.
    pub uid: u32,
}

/// What a confined tool may touch. Everything else is refused by the kernel.
#[derive(Clone, Debug)]
pub struct OsBoundary {
    pub(crate) workdir: PathBuf,
    pub(crate) read: Vec<PathBuf>,
    pub(crate) exec: Vec<PathBuf>,
    pub(crate) protected: Vec<PathBuf>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) env: Vec<(String, String)>,
}

impl OsBoundary {
    /// A boundary with one read-write workdir, running the tool as `uid`/`gid`.
    pub fn new(workdir: impl Into<PathBuf>, uid: u32, gid: u32) -> Self {
        Self {
            workdir: workdir.into(),
            read: Vec::new(),
            exec: Vec::new(),
            protected: Vec::new(),
            uid,
            gid,
            env: Vec::new(),
        }
    }

    /// Run each tool as a uid from `lo..=hi`, distinct per concurrent tool (stub).
    pub fn uid_range(mut self, lo: u32, hi: u32) -> Self {
        let _ = hi;
        self.uid = lo;
        self
    }

    /// A path no allowed root may contain or lie within (refused at spawn otherwise).
    pub fn protect(mut self, p: impl Into<PathBuf>) -> Self {
        self.protected.push(p.into());
        self
    }

    /// An extra read-only root.
    pub fn allow_read(mut self, p: impl Into<PathBuf>) -> Self {
        self.read.push(p.into());
        self
    }

    /// An extra file the tool may execute (the tool binary itself is always allowed).
    pub fn allow_exec(mut self, p: impl Into<PathBuf>) -> Self {
        self.exec.push(p.into());
        self
    }

    /// An environment variable for the tool (the gateway's environment is not passed).
    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }

    /// Starts `prog` (an absolute path) inside the boundary, or refuses. On `Err` no tool
    /// process exists. There is no unconfined fallback.
    pub fn spawn(&self, prog: &Path, args: &[String]) -> Result<Confined, BoundaryError> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            linux::spawn(self, prog, args)
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            let _ = (prog, args, &self.workdir, self.uid, self.gid);
            Err(BoundaryError::Unsupported(format!(
                "strict mode needs Linux on x86_64 (this is {} {}); \
                 no tool is started without the OS boundary",
                std::env::consts::OS,
                std::env::consts::ARCH
            )))
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod seccomp;
