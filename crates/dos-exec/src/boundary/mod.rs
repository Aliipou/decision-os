//! The OS boundary for tool processes (MEDIATION-01). Design: `design/os-boundary.md`.
//!
//! On Linux x86_64 a tool runs in a new network namespace, a Landlock domain (fs ABI >= 3
//! required; TCP and scopes when the kernel has them), under a seccomp-bpf allowlist that
//! refuses every socket call that could reach a name (only an anonymous
//! `socketpair(AF_UNIX, SOCK_SEQPACKET)` is left, for std's spawn), as a uid of its own (one per concurrent tool, from a configured
//! range) and a gid other than the gateway's, with a cleared environment.
//!
//! Capability channel (RT37-1): the tool holds no ambient authority to reach the gateway. Its
//! only channel to the PEP is the three pipes the gateway creates before confinement and
//! installs at the fixed descriptors 0 (requests in), 1 (replies out) and 2 (log out). It
//! inherits no other descriptor (the spawn refuses otherwise) and cannot create one that
//! reaches outside: no `socket`, `connect`, `bind`, `accept`, `sendto`/`sendmsg` or fd
//! passing. All of it is set up on a throwaway thread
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
    /// Holds `uid` for this tool; dropped with the `Confined` (or by the holder of
    /// [`Confined::into_parts`]) once the tool has exited.
    pub(crate) lease: UidLease,
}

impl Confined {
    /// The child and the lease on its uid. Keep the lease until the child has been waited
    /// for: dropping it frees the uid for another tool.
    pub fn into_parts(self) -> (Child, UidLease) {
        (self.child, self.lease)
    }
}

/// Uids leased to running tools of this gateway process.
static LEASED: std::sync::Mutex<std::collections::BTreeSet<u32>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn leased() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<u32>> {
    // The set stays consistent under a panic (single insert/remove), so poison is ignored.
    LEASED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A tool uid, reserved for one tool until dropped.
#[derive(Debug)]
pub struct UidLease {
    uid: u32,
}

impl UidLease {
    /// The first uid in `lo..=hi` that is neither leased nor in `busy` (uids that own a
    /// process right now), reserved; `None` when every uid is taken.
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "x86_64")),
        allow(dead_code)
    )]
    pub(crate) fn take(lo: u32, hi: u32, busy: &std::collections::BTreeSet<u32>) -> Option<Self> {
        let mut set = leased();
        let uid = (lo..=hi).find(|u| !set.contains(u) && !busy.contains(u))?;
        set.insert(uid);
        Some(Self { uid })
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }
}

impl Drop for UidLease {
    fn drop(&mut self) {
        leased().remove(&self.uid);
    }
}

/// What a confined tool may touch. Everything else is refused by the kernel.
#[derive(Clone, Debug)]
pub struct OsBoundary {
    pub(crate) workdir: PathBuf,
    pub(crate) read: Vec<PathBuf>,
    pub(crate) exec: Vec<PathBuf>,
    pub(crate) protected: Vec<PathBuf>,
    /// Tool uids, inclusive; each concurrent tool gets a different one.
    pub(crate) uids: (u32, u32),
    pub(crate) gid: u32,
    pub(crate) env: Vec<(String, String)>,
}

impl OsBoundary {
    /// A boundary with one read-write workdir, running the tool as `uid`/`gid`. With a single
    /// uid only one tool runs at a time (a second concurrent spawn refuses); see
    /// [`OsBoundary::uid_range`].
    pub fn new(workdir: impl Into<PathBuf>, uid: u32, gid: u32) -> Self {
        Self {
            workdir: workdir.into(),
            read: Vec::new(),
            exec: Vec::new(),
            protected: Vec::new(),
            uids: (uid, uid),
            gid,
            env: Vec::new(),
        }
    }

    /// Run each tool as a uid from `lo..=hi`, distinct per concurrent tool: a uid is not
    /// handed out while another tool of this gateway holds it, nor while any process owns
    /// it. When every uid is taken, `spawn` refuses. The range must not contain 0 or the
    /// gateway's uids. Separate uids are why tools cannot signal each other (`kill` is
    /// allowed by seccomp for a tool's own children; the kernel refuses it across uids).
    pub fn uid_range(mut self, lo: u32, hi: u32) -> Self {
        self.uids = (lo, hi);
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
            let _ = (prog, args, &self.workdir, self.uids, self.gid);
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

#[cfg(test)]
mod tests {
    use super::UidLease;
    use std::collections::BTreeSet;

    #[test]
    fn leases_are_distinct_exhaust_and_free_on_drop() {
        let none = BTreeSet::new();
        let a = UidLease::take(4_000_001, 4_000_002, &none);
        let b = UidLease::take(4_000_001, 4_000_002, &none);
        let (ua, ub) = (a.as_ref().map(UidLease::uid), b.as_ref().map(UidLease::uid));
        assert!(ua.is_some() && ub.is_some() && ua != ub, "{ua:?} {ub:?}");
        assert!(UidLease::take(4_000_001, 4_000_002, &none).is_none());
        drop(b);
        let c = UidLease::take(4_000_001, 4_000_002, &none);
        assert_eq!(c.as_ref().map(UidLease::uid), ub);
        // A uid that owns a process is skipped even when no lease holds it.
        drop(c);
        let busy: BTreeSet<u32> = ub.into_iter().collect();
        assert!(UidLease::take(4_000_001, 4_000_002, &busy).is_none());
        drop(a);
    }
}
