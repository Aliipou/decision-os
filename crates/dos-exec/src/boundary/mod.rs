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

pub mod config;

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

/// Serialises tool starts in this gateway process: the uid is chosen, and the tool already
/// runs as it (so `/proc` shows it in use), before the next start looks.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The first uid in `lo..=hi` that is not in `busy` (uids that own a process, zombies
/// included), or `None` when every uid is in use.
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "x86_64")),
    allow(dead_code)
)]
pub(crate) fn free_uid(lo: u32, hi: u32, busy: &std::collections::BTreeSet<u32>) -> Option<u32> {
    (lo..=hi).find(|u| !busy.contains(u))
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
    /// The trusted launcher (`dos-confine-launch`); default: beside the gateway executable.
    pub(crate) launcher: Option<PathBuf>,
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
            launcher: None,
        }
    }

    /// Run each tool as a uid from `lo..=hi`, distinct per concurrent tool: a uid is not
    /// handed out while any process owns it (the previous tool, a descendant that outlived
    /// it, or a zombie not yet reaped); starts are serialised. When every uid is in use,
    /// `spawn` refuses. The range must not contain 0 or the
    /// gateway's uids. Separate uids are why tools cannot signal each other (`kill` is
    /// allowed by seccomp for a tool's own children; the kernel refuses it across uids).
    pub fn uid_range(mut self, lo: u32, hi: u32) -> Self {
        self.uids = (lo, hi);
        self
    }

    /// The trusted launcher binary (`dos-confine-launch`). Default: the file of that name in
    /// the gateway executable's directory (or, for a cargo test binary in `deps/`, its parent).
    /// It must be owned by root or by the gateway executable's owner, executable by others
    /// and not writable by group or others; `spawn` refuses otherwise.
    pub fn launcher(mut self, p: impl Into<PathBuf>) -> Self {
        self.launcher = Some(p.into());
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
            let _ = (
                prog,
                args,
                &self.workdir,
                self.uids,
                self.gid,
                &self.launcher,
            );
            Err(BoundaryError::Unsupported(format!(
                "strict mode needs Linux on x86_64 (this is {} {}); \
                 no tool is started without the OS boundary",
                std::env::consts::OS,
                std::env::consts::ARCH
            )))
        }
    }
}

/// Where a confined agent's connection to `127.0.0.1:<port>` (inside its own network
/// namespace) is relayed by the gate: a TCP address or a UNIX socket path in the gate's
/// namespace. Normally one of the gate's own listeners (`decision-os model-proxy`, the SSH
/// ForceCommand gate); nothing else is reachable from inside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressTarget {
    Tcp(std::net::SocketAddr),
    Unix(PathBuf),
}

impl EgressTarget {
    /// `host:port` (an IP address, not a name) or `unix:/abs/path`.
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Some(p) = s.strip_prefix("unix:") {
            let p = PathBuf::from(p);
            // has_root: `/run/x.sock` counts on every host (Windows refuses egress anyway).
            if !p.has_root() {
                return Err(format!(
                    "egress target {s}: the socket path must be absolute"
                ));
            }
            return Ok(Self::Unix(p));
        }
        s.parse()
            .map(Self::Tcp)
            .map_err(|_| format!("egress target {s}: expected ip:port or unix:/path"))
    }
}

impl fmt::Display for EgressTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(a) => write!(f, "{a}"),
            Self::Unix(p) => write!(f, "unix:{}", p.display()),
        }
    }
}

/// Agent mode (design/os-boundary.md, "Agent mode"): the agent process itself, and
/// everything it starts, runs confined. On Linux x86_64: a new network namespace with only a
/// loopback interface on which the gate listens (each [`AgentBoundary::egress`] port, relayed
/// to the gate's own sockets: nothing else is reachable), Landlock (ABI >= 3; read and
/// execute on the system roots, read-write on the workdir and the extra write roots; the
/// protected paths and everything else unreachable; TCP connect only to the egress ports
/// where the kernel has Landlock ABI >= 4), a seccomp allowlist (only `AF_INET`/`AF_INET6`
/// stream and datagram sockets, which reach only that loopback, and anonymous `AF_UNIX`
/// pairs: no raw, packet, netlink or addressable `AF_UNIX` socket; no ptrace,
/// `process_vm_*`, mount, namespaces, bpf, io_uring, keyctl; no `TIOCSTI`/`TIOCLINUX`
/// terminal injection), `no_new_privs` (a setuid binary runs without its privileges), a
/// separate uid and gid with no supplementary groups, and a cleared environment.
///
/// On Windows: the agent runs at Low integrity (a copy of its executable labelled Low;
/// children inherit it): it cannot write objects at Medium or above (the gate's home, policy,
/// keys, audit log, the user's profile) nor open the gate's process for memory access or
/// termination. Windows does **not** stop it from reading files the user can read or from
/// using the network (see the design's per-platform table). Elsewhere it refuses.
#[derive(Clone, Debug)]
pub struct AgentBoundary {
    pub(crate) workdir: PathBuf,
    pub(crate) write: Vec<PathBuf>,
    pub(crate) read: Vec<PathBuf>,
    pub(crate) exec: Vec<PathBuf>,
    pub(crate) protected: Vec<PathBuf>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) env: Vec<(String, String)>,
    pub(crate) egress: Vec<(u16, EgressTarget)>,
    pub(crate) launcher: Option<PathBuf>,
    pub(crate) piped: bool,
}

/// A running confined agent.
pub struct AgentRun {
    pub child: Child,
    /// Linux: the Landlock ABI the kernel enforced. Windows: 0.
    pub landlock_abi: i32,
    /// What this platform enforces, one line (printed by the CLI).
    pub enforced: String,
    /// Windows: the directory holding the Low-labelled executable copy, removed by
    /// [`AgentRun::wait`].
    pub(crate) scratch: Option<PathBuf>,
}

impl AgentRun {
    /// Waits for the agent, then kills whatever it left running under its uid (Linux) and
    /// removes the Low-labelled copy (Windows). The agent's exit code; 1 if killed by a signal.
    pub fn wait(mut self) -> std::io::Result<i32> {
        let st = self.child.wait();
        reap_ended_tools();
        if let Some(d) = self.scratch.take() {
            let _ = std::fs::remove_dir_all(d);
        }
        Ok(st?.code().unwrap_or(1))
    }
}

impl AgentRun {
    /// As [`AgentRun::wait`], collecting the piped output (see [`AgentBoundary::piped_stdio`]).
    pub fn wait_with_output(mut self) -> std::io::Result<std::process::Output> {
        let scratch = self.scratch.take();
        let out = self.child.wait_with_output();
        reap_ended_tools();
        if let Some(d) = scratch {
            let _ = std::fs::remove_dir_all(d);
        }
        out
    }
}

impl AgentBoundary {
    /// An agent confined to `workdir` (read, write, execute) running as `uid`/`gid` on Linux
    /// (both ignored on Windows, where the user's own account runs at Low integrity).
    pub fn new(workdir: impl Into<PathBuf>, uid: u32, gid: u32) -> Self {
        Self {
            workdir: workdir.into(),
            write: Vec::new(),
            read: Vec::new(),
            exec: Vec::new(),
            protected: Vec::new(),
            uid,
            gid,
            env: Vec::new(),
            egress: Vec::new(),
            launcher: None,
            piped: false,
        }
    }

    /// Replaces the workdir.
    pub fn workdir(mut self, p: impl Into<PathBuf>) -> Self {
        self.workdir = p.into();
        self
    }

    /// Replaces the agent uid (Linux).
    pub fn uid(mut self, uid: u32) -> Self {
        self.uid = uid;
        self
    }

    /// Replaces the agent gid (Linux).
    pub fn gid(mut self, gid: u32) -> Self {
        self.gid = gid;
        self
    }

    /// Another read-write root (the agent's own state, e.g. its config directory).
    pub fn allow_write(mut self, p: impl Into<PathBuf>) -> Self {
        self.write.push(p.into());
        self
    }

    /// Another read-only root.
    pub fn allow_read(mut self, p: impl Into<PathBuf>) -> Self {
        self.read.push(p.into());
        self
    }

    /// Another root the agent may read and execute (e.g. where the agent is installed).
    pub fn allow_exec(mut self, p: impl Into<PathBuf>) -> Self {
        self.exec.push(p.into());
        self
    }

    /// A path no allowed root may contain or lie within (the gate's home, token files).
    pub fn protect(mut self, p: impl Into<PathBuf>) -> Self {
        self.protected.push(p.into());
        self
    }

    /// An environment variable for the agent (the caller's environment is not passed).
    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }

    /// Relay the agent's connections to `127.0.0.1:<port>` (inside its namespace) to `to`.
    pub fn egress(mut self, port: u16, to: EgressTarget) -> Self {
        self.egress.push((port, to));
        self
    }

    /// The trusted launcher (Linux); default beside the gate executable.
    pub fn launcher(mut self, p: impl Into<PathBuf>) -> Self {
        self.launcher = Some(p.into());
        self
    }

    /// Pipe the agent's stdin, stdout and stderr instead of inheriting them (tests, embedding).
    pub fn piped_stdio(mut self) -> Self {
        self.piped = true;
        self
    }

    /// Starts `prog` (an absolute path) confined, or refuses. On `Err` no agent process exists.
    pub fn launch(&self, prog: &Path, args: &[String]) -> Result<AgentRun, BoundaryError> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            linux_agent::launch(self, prog, args)
        }
        #[cfg(windows)]
        {
            windows_agent::launch(self, prog, args)
        }
        #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64"), windows)))]
        {
            let _ = (prog, args);
            Err(BoundaryError::Unsupported(format!(
                "agent confinement needs Linux on x86_64 or Windows (this is {} {}); \
                 the agent is not started",
                std::env::consts::OS,
                std::env::consts::ARCH
            )))
        }
    }
}

/// Kills what ended tools left behind (RT37b-4): for every tool this gateway started whose
/// own process has ended, every process still owning its uid is killed (the uid is exclusive
/// to that tool), and the uid is released. The proxy calls this when its tool ends; `spawn`
/// calls it when the uid range is exhausted. A no-op where the boundary is unsupported.
pub fn reap_ended_tools() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        // Under the start lock: no start can hand out a uid while it is being reaped.
        let _start = SPAWN_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        linux::reap_ended(0, u32::MAX);
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod agent_unit_tests;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_agent;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod seccomp;
#[cfg(windows)]
mod windows_agent;

#[cfg(test)]
mod tests {
    use super::free_uid;
    use std::collections::BTreeSet;

    #[test]
    fn a_uid_in_use_is_not_handed_out() {
        let none = BTreeSet::new();
        assert_eq!(free_uid(61001, 61002, &none), Some(61001));
        let one: BTreeSet<u32> = [61001].into();
        assert_eq!(free_uid(61001, 61002, &one), Some(61002));
        let both: BTreeSet<u32> = [61001, 61002].into();
        assert_eq!(free_uid(61001, 61002, &both), None);
        assert_eq!(free_uid(61002, 61001, &none), None);
    }
}
