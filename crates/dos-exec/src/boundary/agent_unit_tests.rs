//! Unit tests of the agent seccomp allowlist (design/os-boundary.md, "Agent mode").
#![allow(clippy::unwrap_used)]

use super::seccomp::{agent_allowlist, agent_filters};

#[test]
fn agent_filters_compile() {
    assert!(agent_filters().is_ok());
}

/// Still refused for the agent: everything the tool profile refuses for escape reasons.
#[test]
fn agent_keeps_the_escape_refusals() {
    let m = agent_allowlist().unwrap();
    for s in [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_io_uring_setup,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_mount,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_open_by_handle_at,
        libc::SYS_init_module,
        libc::SYS_seccomp,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_fanotify_init,
        libc::SYS_chown,
        libc::SYS_mknod,
    ] {
        assert!(
            !m.contains_key(&s),
            "syscall {s} must not be allowed for the agent"
        );
    }
}

/// `socket`, `socketpair` and `ioctl` are conditional (never unconditional) for the agent:
/// socket has exactly the four inet/inet6 x stream/dgram rules, socketpair one AF_UNIX rule,
/// ioctl one rule (two "not equal" conditions: TIOCSTI, TIOCLINUX).
#[test]
fn agent_socket_socketpair_ioctl_are_conditional() {
    let m = agent_allowlist().unwrap();
    assert_eq!(m.get(&libc::SYS_socket).map(Vec::len), Some(4));
    assert_eq!(m.get(&libc::SYS_socketpair).map(Vec::len), Some(1));
    assert_eq!(m.get(&libc::SYS_ioctl).map(Vec::len), Some(1));
    assert_eq!(m.get(&libc::SYS_clone).map(Vec::len), Some(1));
}
