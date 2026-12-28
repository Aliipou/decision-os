//! The seccomp-bpf layer (x86_64). Two filters:
//!
//! 1. `clone3` returns `ENOSYS`, so libc falls back to `clone`, whose flags a filter can read
//!    (`clone3` passes them in memory).
//! 2. The allowlist: everything not listed returns `EPERM`. Not listed, among others: ptrace,
//!    `process_vm_*`, `pidfd_getfd`, io_uring, bpf, perf, userfaultfd, keyctl, mount and
//!    namespace calls (`unshare`, `setns`), `open_by_handle_at`, `memfd_create`, module and
//!    kexec calls, SysV and POSIX message IPC, `chown`, `mknod`, `inotify_*` and `fanotify_*`,
//!    and every socket call that creates an addressable socket or names an address (`socket`,
//!    `connect`, `bind`, `listen`, `accept*`, `sendto`, `sendmsg`, `sendmmsg`, `recvmsg`,
//!    `recvmmsg`, `shutdown`, `get/setsockopt`, `getsockname`, `getpeername`): the tool
//!    reaches the PEP only through the inherited pipes at fds 0-2 (RT37-1: a pathname
//!    `AF_UNIX` socket is not refused by a network namespace, nor by Landlock before ABI 9).
//!    Exception: `socketpair(AF_UNIX, SOCK_SEQPACKET)` and `recvfrom`, which std's
//!    `Command::spawn` needs on Linux; an anonymous pair reaches nothing outside.
//!    `clone` only without namespace flags. `kill`/`tkill`/`tgkill` stay allowed: a tool may
//!    signal its own children; other tools and the gateway run as other uids, so the kernel
//!    refuses those signals.
//!
//! Both are installed for the calling thread only (no TSYNC) and inherited by its children.

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use std::collections::BTreeMap;

/// Syscalls allowed without conditions.
const ALLOW: &[libc::c_long] = &[
    // memory, process lifetime, threads
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_msync,
    libc::SYS_mincore,
    libc::SYS_membarrier,
    libc::SYS_arch_prctl,
    libc::SYS_prctl,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_get_robust_list,
    libc::SYS_rseq,
    libc::SYS_futex,
    libc::SYS_futex_waitv,
    libc::SYS_clone3, // returns ENOSYS through filter 1
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_restart_syscall,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_setaffinity,
    libc::SYS_sched_getparam,
    libc::SYS_sched_getscheduler,
    libc::SYS_sched_get_priority_max,
    libc::SYS_sched_get_priority_min,
    libc::SYS_getpriority,
    libc::SYS_getrlimit,
    libc::SYS_setrlimit,
    libc::SYS_prlimit64,
    libc::SYS_getrusage,
    libc::SYS_sysinfo,
    libc::SYS_times,
    libc::SYS_uname,
    libc::SYS_getrandom,
    libc::SYS_getcpu,
    // signals (cross-uid signals are refused by the kernel; Landlock scopes them on ABI 6)
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigpending,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_sigsuspend,
    libc::SYS_sigaltstack,
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_tgkill,
    libc::SYS_alarm,
    libc::SYS_getitimer,
    libc::SYS_setitimer,
    libc::SYS_timer_create,
    libc::SYS_timer_settime,
    libc::SYS_timer_gettime,
    libc::SYS_timer_getoverrun,
    libc::SYS_timer_delete,
    libc::SYS_signalfd,
    libc::SYS_signalfd4,
    // time
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_gettimeofday,
    libc::SYS_time,
    libc::SYS_timerfd_create,
    libc::SYS_timerfd_settime,
    libc::SYS_timerfd_gettime,
    // identity (setuid & co. are needed by the spawn itself; after the drop they cannot
    // regain anything: no capabilities, no_new_privs)
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_gettid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getresuid,
    libc::SYS_getresgid,
    libc::SYS_getgroups,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setgroups,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setfsuid,
    libc::SYS_setfsgid,
    libc::SYS_capget,
    libc::SYS_setsid,
    libc::SYS_getsid,
    libc::SYS_setpgid,
    libc::SYS_getpgid,
    libc::SYS_getpgrp,
    // files (Landlock decides which paths)
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_preadv2,
    libc::SYS_pwritev2,
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_creat,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_stat,
    libc::SYS_fstat,
    libc::SYS_lstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_lseek,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_getcwd,
    libc::SYS_chdir,
    libc::SYS_fchdir,
    libc::SYS_getdents,
    libc::SYS_getdents64,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_sync_file_range,
    libc::SYS_fadvise64,
    libc::SYS_readahead,
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_umask,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_utimensat,
    libc::SYS_futimesat,
    libc::SYS_flock,
    libc::SYS_fcntl,
    libc::SYS_ioctl,
    libc::SYS_dup,
    libc::SYS_dup2,
    libc::SYS_dup3,
    libc::SYS_pipe,
    libc::SYS_pipe2,
    libc::SYS_sendfile,
    libc::SYS_copy_file_range,
    libc::SYS_splice,
    libc::SYS_tee,
    // readiness
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_select,
    libc::SYS_pselect6,
    libc::SYS_epoll_create,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_eventfd,
    libc::SYS_eventfd2,
    // No socket call that names an address (RT37-1): the PEP channel is the inherited pipes
    // at fds 0-2. Only `socketpair(AF_UNIX, SOCK_SEQPACKET)` (rule below) and `recvfrom` on
    // such a pair: std's `Command::spawn` on Linux uses that pair for the child's exec-error
    // report. Both ends belong to the caller, a seqpacket socket ignores destination
    // addresses, and `connect`, `bind`, `sendto`, `sendmsg` stay refused, so no name outside
    // the sandbox becomes reachable.
    libc::SYS_recvfrom,
];

/// `SOCK_TYPE_MASK` of `<linux/net.h>`: the type bits of `socket`'s second argument, without
/// `SOCK_CLOEXEC` / `SOCK_NONBLOCK`.
const SOCK_TYPE_MASK: u64 = 0xf;

/// Namespace flags `clone` must not carry (`CLONE_NEWTIME` shares bits with the exit
/// signal in `clone`, so it is left to `clone3`, which returns ENOSYS).
const CLONE_NS: u64 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWCGROUP) as u64;

fn err(e: seccompiler::BackendError) -> String {
    e.to_string()
}

/// The allowlist as syscall number -> rules (empty = unconditional).
pub(super) fn allowlist() -> Result<BTreeMap<i64, Vec<SeccompRule>>, String> {
    let mut m: BTreeMap<i64, Vec<SeccompRule>> = ALLOW.iter().map(|s| (*s, vec![])).collect();
    let no_ns = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(CLONE_NS),
        0,
    )
    .map_err(err)?;
    m.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![no_ns]).map_err(err)?],
    );
    let unix = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::AF_UNIX as u64,
    )
    .map_err(err)?;
    let seqpacket = SeccompCondition::new(
        1,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
        libc::SOCK_SEQPACKET as u64,
    )
    .map_err(err)?;
    m.insert(
        libc::SYS_socketpair,
        vec![SeccompRule::new(vec![unix, seqpacket]).map_err(err)?],
    );
    Ok(m)
}

/// Agent mode (design/os-boundary.md, "Agent mode"): calls an agent runtime (node, a shell,
/// git) needs on top of the tool allowlist. The socket calls are safe to allow because
/// `socket` itself is restricted below: the only addressable sockets an agent can create are
/// `AF_INET`/`AF_INET6`, and its network namespace holds nothing but the gate's listeners on
/// loopback. `inotify_*` is allowed (file watchers); it reveals only events on files the
/// agent can read anyway (Landlock refuses the protected paths at open, and a watch needs read
/// permission by DAC). `memfd_create` gives anonymous memory; executing it is refused by
/// Landlock (not beneath an execute rule). `pidfd_open` is allowed; using a pidfd to signal
/// or to take a descriptor is still checked by uid and ptrace rules (`pidfd_getfd` stays
/// refused).
const AGENT_EXTRA: &[libc::c_long] = &[
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmsg,
    libc::SYS_recvmmsg,
    libc::SYS_shutdown,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_inotify_init,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    libc::SYS_inotify_rm_watch,
    libc::SYS_memfd_create,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
];

/// `TIOCSTI` (push a byte into the terminal's input queue) and `TIOCLINUX` (console
/// selection, can also inject): an agent that inherits the user's terminal could type
/// commands into the shell that started it, outside the sandbox, once it exits.
const TTY_INJECT: [u64; 2] = [libc::TIOCSTI, libc::TIOCLINUX];

/// The agent allowlist: the tool allowlist, [`AGENT_EXTRA`], `socket` only for
/// `AF_INET`/`AF_INET6` with `SOCK_STREAM` or `SOCK_DGRAM` (no `SOCK_RAW`, no `AF_UNIX`,
/// `AF_NETLINK`, `AF_PACKET` or any other family), `socketpair` for `AF_UNIX` of any type
/// (anonymous: libuv uses stream pairs for child stdio), and `ioctl` with any request but
/// [`TTY_INJECT`].
pub(super) fn agent_allowlist() -> Result<BTreeMap<i64, Vec<SeccompRule>>, String> {
    let mut m = allowlist()?;
    for s in AGENT_EXTRA {
        m.insert(*s, vec![]);
    }
    let arg = |i: u8, op: SeccompCmpOp, v: u64| {
        SeccompCondition::new(i, SeccompCmpArgLen::Dword, op, v).map_err(err)
    };
    let mut socket = Vec::new();
    for fam in [libc::AF_INET, libc::AF_INET6] {
        for ty in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
            socket.push(
                SeccompRule::new(vec![
                    arg(0, SeccompCmpOp::Eq, fam as u64)?,
                    arg(1, SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK), ty as u64)?,
                ])
                .map_err(err)?,
            );
        }
    }
    m.insert(libc::SYS_socket, socket);
    m.insert(
        libc::SYS_socketpair,
        vec![SeccompRule::new(vec![arg(0, SeccompCmpOp::Eq, libc::AF_UNIX as u64)?]).map_err(err)?],
    );
    // The request number is an `unsigned int` in the kernel: comparing the low 32 bits is
    // exactly what the kernel acts on.
    m.insert(
        libc::SYS_ioctl,
        vec![
            SeccompRule::new(vec![
                arg(1, SeccompCmpOp::Ne, TTY_INJECT[0])?,
                arg(1, SeccompCmpOp::Ne, TTY_INJECT[1])?,
            ])
            .map_err(err)?,
        ],
    );
    Ok(m)
}

/// The agent filters, in installation order: `clone3` -> ENOSYS, then the agent allowlist.
pub(super) fn agent_filters() -> Result<[BpfProgram; 2], String> {
    build(agent_allowlist()?)
}

/// Installs the agent filters on the calling thread.
pub(super) fn install_agent() -> Result<(), String> {
    for f in agent_filters()? {
        seccompiler::apply_filter(&f).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Both filters, in installation order.
pub(super) fn filters() -> Result<[BpfProgram; 2], String> {
    build(allowlist()?)
}

fn build(allow: BTreeMap<i64, Vec<SeccompRule>>) -> Result<[BpfProgram; 2], String> {
    let arch = TargetArch::x86_64;
    let clone3: BTreeMap<i64, Vec<SeccompRule>> = [(libc::SYS_clone3, vec![])].into();
    let f1 = SeccompFilter::new(
        clone3,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .map_err(err)?;
    let f2 = SeccompFilter::new(
        allow,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(err)?;
    Ok([
        BpfProgram::try_from(f1).map_err(err)?,
        BpfProgram::try_from(f2).map_err(err)?,
    ])
}

/// Installs both filters on the calling thread (sets no_new_privs first).
pub(super) fn install() -> Result<(), String> {
    for f in filters()? {
        seccompiler::apply_filter(&f).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_syscalls_are_not_allowed() {
        let m = allowlist().unwrap_or_default();
        assert!(!m.is_empty());
        for s in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_getfd,
            libc::SYS_pidfd_open,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_memfd_create,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_kexec_load,
            libc::SYS_shmget,
            libc::SYS_msgget,
            libc::SYS_semget,
            libc::SYS_mq_open,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_lchown,
            libc::SYS_fchownat,
            libc::SYS_mknod,
            libc::SYS_mknodat,
            libc::SYS_seccomp,
            libc::SYS_personality,
            libc::SYS_landlock_create_ruleset,
        ] {
            assert!(!m.contains_key(&s), "syscall {s} must not be allowed");
        }
        // Conditional, not unconditional. (`socket`/`socketpair` were conditional on AF_UNIX
        // before RT37-1; they are now refused outright, see the test below.)
        assert!(
            m.get(&libc::SYS_clone).is_some_and(|r| !r.is_empty()),
            "clone must be conditional"
        );
    }

    /// RT37-1: no ambient socket authority. The only channel is the inherited PEP pipes, so
    /// no call that creates an addressable socket or names an address is allowed, with or
    /// without arguments. `socketpair` is allowed only under a condition (AF_UNIX,
    /// SOCK_SEQPACKET: std's spawn channel), and `recvfrom` (receive on such a pair).
    #[test]
    fn sockets_and_file_watches_are_refused() {
        let m = allowlist().unwrap_or_default();
        assert!(!m.is_empty());
        assert!(
            m.get(&libc::SYS_socketpair).is_some_and(|r| r.len() == 1),
            "socketpair must be allowed only under its one AF_UNIX/SOCK_SEQPACKET rule"
        );
        for s in [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
            libc::SYS_shutdown,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_setsockopt,
            libc::SYS_getsockopt,
            libc::SYS_inotify_init,
            libc::SYS_inotify_init1,
            libc::SYS_inotify_add_watch,
            libc::SYS_inotify_rm_watch,
            libc::SYS_fanotify_init,
            libc::SYS_fanotify_mark,
        ] {
            assert!(!m.contains_key(&s), "syscall {s} must not be allowed");
        }
    }

    #[test]
    fn filters_compile() {
        assert!(filters().is_ok());
    }
}
