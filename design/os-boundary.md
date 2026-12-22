# OS-level boundary for tool processes (MEDIATION-01, gap E2E-56)

Owner priority 2026-12-22. Target: Linux, including WSL2. CI on GitHub Ubuntu runners is the
test bed until WSL on the dev machine is repaired.

## Goal

The PEP decides on the strings of a call. Once a tool process (the governed MCP server and
everything it starts) runs, it can do anything its OS identity can do. String checks
(`docs/SELF-PROTECTION.md`, PR #16) are defence in depth only. Complete mediation means: a
confined tool process **physically cannot** cause an effect except through the PEP channel,
because the kernel refuses it, not because a string matched.

### Capability channel (round 2, RT37-1)

Round 1 claimed "there is no TCP or socket exit". That was wrong: the seccomp filter allowed
`socket(AF_UNIX)` + `connect`, a network namespace scopes only abstract `AF_UNIX` names, and
Landlock cannot refuse `connect()` to a pathname socket before ABI 9 (CI kernel: ABI 8). A
confined tool connected to a world-connectable gateway socket (red-team test
`rt37_unix_socket.rs`, run 50969208036: "confined output: OK CONNECTED").

Round 2 removes the ambient authority instead of filtering names. **The tool cannot create an
addressable socket of any family, nor name an address**: seccomp refuses `socket`, `connect`,
`bind`, `listen`, `accept`, `accept4`, `sendto`, `sendmsg`, `sendmmsg`, `recvmsg`,
`recvmmsg`, `shutdown`, `get/setsockopt`, `getsockname`, `getpeername` with `EPERM`. A tool
that needs a socket API gets `EPERM`. One exception, found by CI (run 50971793763: every
confined spawn failed with EPERM): Rust std's `Command::spawn` on Linux reports exec errors
over a `socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC)` and reads it with `recv`
(`recvfrom`). So `socketpair` is allowed when its family is `AF_UNIX` and its type is
`SOCK_SEQPACKET` (flags aside), and `recvfrom` is allowed. Such a pair has no name: both ends
belong to the caller, it cannot be bound or connected (refused), a seqpacket socket ignores
destination addresses (`unix_seqpacket_sendmsg` clears `msg_name`), and `sendto`/`sendmsg`
are refused anyway. It gives no reach outside the sandbox. A stream pair
(`UnixStream::pair`) is refused (tested). Its only channel to the PEP is an explicitly granted capability:

| fd | Direction | What |
|---|---|---|
| 0 | gateway -> tool | requests (MCP JSON-RPC lines from `dos_exec::Proxy`) |
| 1 | tool -> gateway | replies; every `tools/call` is gated by the proxy |
| 2 | tool -> gateway | log lines, re-emitted by the gateway as `[tool <server>] ...` with every control character, bidi control and line separator escaped (`proxy::tool_stderr_line`) |

The three are anonymous pipes the gateway creates before confinement (close-on-exec in the
gateway, installed at 0-2 in the child by std's `Command`). No other descriptor is
inheritable: the spawn refuses if any gateway fd >= 3 lacks `FD_CLOEXEC`
(`BoundaryError::InheritableFd`), and the CI test reads `/proc/<tool>/fd` and finds exactly
`0 1 2`, all `pipe:[...]`.

Deviation from the brief, on purpose: the brief asked for a pre-connected `socketpair` at a
fixed fd. Pipes at 0-2 are used instead because (1) installing a descriptor at a fixed
number other than 0-2 needs `dup2` in a `pre_exec` hook, which is `unsafe` (dos-exec is
`forbid(unsafe_code)`); (2) a pipe carries no ancillary data, so no descriptor or credential
can be passed either way (`SCM_RIGHTS`), and the tool needs no socket call at all, so all of
them are refused; (3) the MCP stdio transport already uses 0/1, and the red-team test reads
the tool's stdout as `ChildStdout`, which std only provides for its own pipe. The property
the brief asks for holds: a pre-connected channel created by the gateway, granted
explicitly, not reachable by any name.

The tool cannot reach the gateway's approvals UI on 127.0.0.1 or any gateway socket, which
would otherwise let it approve its own calls (S0 self-approval).

Done means: the tests in "Test plan" pass on an Ubuntu runner as root, with an unconfined
control showing the same attempts succeed; the failure-mode tests show refusal; and a Lean
model states the containment under named kernel hypotheses.

Out of scope: Windows and macOS enforcement (strict mode refuses there), the gateway CLI flag
that turns this on (follow-up), egress through a PEP-mediated proxy for tools that need the
network.

## Effects confined

| Effect | Primary layer | Second layer |
|---|---|---|
| Write a protected path (gateway home: policy, `audit.jsonl`, keys, approvals) | Landlock fs: write only beneath the workdir | separate uid (DAC) |
| Read a secret file (audit key, policy, anything outside read roots) | Landlock fs: read only beneath read roots + workdir | separate uid |
| Read secrets from the environment | environment cleared, allowlist only | - |
| Write via symlink, hardlink or rename out of the workdir | Landlock checks the resolved inode; `Refer` not granted outside workdir | `fs.protected_hardlinks`, uid |
| Truncate a protected file | Landlock `Truncate` (ABI 3) | uid |
| Network egress (1.1.1.1:443) | seccomp: no socket call at all | new empty network namespace; Landlock TCP (ABI >= 4, best effort) |
| Connect to gateway ports on localhost (approvals UI) | seccomp: no socket call | netns (its own loopback); Landlock TCP |
| Connect to gateway abstract UNIX sockets | seccomp: no socket call | netns (abstract names are per netns); Landlock scope (ABI >= 6, best effort) |
| Connect to a pathname UNIX socket (gateway socket, D-Bus, X11) (RT37-1) | seccomp: no socket call | DAC only. Not netns (pathname sockets are not per netns), not Landlock before ABI 9 |
| Use an inherited descriptor other than the PEP channel | refuse to spawn if any fd >= 3 is inheritable; only pipes 0-2 are installed | - |
| Watch protected files (inotify, fanotify) | seccomp: `inotify_*`, `fanotify_*` not allowed | fanotify needs `CAP_SYS_ADMIN` |
| Signal another tool | a distinct uid per concurrent tool from a configured range (`uid_range`); the kernel refuses signals across uids | - |
| Forge a gateway line on stderr (`\r`, ESC, bidi) | every control character escaped after the `[tool <server>]` prefix | - |
| Spawn another program (`execve /bin/sh`) | Landlock `Execute` only on the tool binary and the ELF loader | every descendant inherits all layers |
| ptrace, `process_vm_*`, `/proc/<gateway>/mem` | seccomp (ptrace, process_vm_* not allowed); Landlock ptrace scoping; `/proc` not a read root | uid; Yama |
| Kernel attack surface (io_uring, bpf, userfaultfd, keyctl, mount, unshare, setns, `open_by_handle_at`, `memfd_create`, ...) | seccomp allowlist (default action `EPERM`) | - |
| Leaked writable fds of the gateway | refuse to spawn if any fd >= 3 lacks `FD_CLOEXEC` | - |
| Signals to the gateway | uid (cannot signal another uid); the tool gid also differs from the gateway's real and effective gid | Landlock signal scope (ABI >= 6) |

## Two approaches

**(A) In-process setup in Rust (chosen).** `dos_exec::boundary::OsBoundary::spawn` starts a
throwaway thread that, in order: `unshare(CLONE_NEWNET)`; restricts itself with a Landlock
ruleset; installs a seccomp-bpf allowlist; then spawns the tool with `Command::uid/gid`,
`env_clear`, piped stdio. Network namespace, Landlock domain, no_new_privs and seccomp filter
are per thread and inherited by children, so only that thread and the tool are restricted; the
gateway is not. Crates: `landlock` 0.4.8, `seccompiler` 0.5.0, `nix` 0.32 (only `unshare`,
`fcntl`, `geteuid`). **No `unsafe` in our code**: every syscall goes through a safe wrapper,
and the uid drop is std's `CommandExt::uid/gid` (std does `setgroups(0)`, `setgid`, `setuid`
in the child before `execve`). So `dos-exec` keeps `#![forbid(unsafe_code)]`.

**(B) bubblewrap or nsjail as a wrapper.** Mature and featureful (mount namespace, pivot_root),
but: an external setuid or userns binary in the trusted base, a version we do not pin or test,
its own config language between the PEP and the kernel, and on Ubuntu 24.04 unprivileged
user namespaces are restricted by AppArmor, so `bwrap` often fails or needs setuid. It also
gives no handle on failure modes: a missing `bwrap` is a separate refusal path, and argument
mistakes silently weaken the sandbox.

Choice: (A). Fewer moving parts in the trusted base, every layer checked in our code with a
typed error, testable in CI, and the same code works under WSL2.

Deviation from the brief, on purpose: the brief suggested Landlock ABI >= 4 as a hard
requirement. Required here is **ABI >= 3** (fs incl. `Refer` and `Truncate`, kernel >= 6.2).
TCP is already refused by two required layers (seccomp socket filter, empty netns), so ABI 4
TCP rules are added best effort as a third layer. Requiring ABI 4 would refuse every WSL2
kernel on the 6.6 LTS line without adding a guarantee. The applied ABI is reported and printed
by CI.

## Failure modes (each refuses; nothing runs unconfined)

`spawn` returns `Err(BoundaryError)` and no tool process exists when:

1. Landlock is not built in or not enabled, or the ABI is < 3 (`HardRequirement` on the ABI 3
   fs rights; a `NotEnforced` or partial status of the required rights also refuses).
2. `no_new_privs` could not be set.
3. The seccomp filter cannot be built or installed.
4. `unshare(CLONE_NEWNET)` fails (no `CAP_SYS_ADMIN`).
5. The uid drop fails (`setuid`/`setgid` error is returned by `spawn`); the uid range is
   empty or contains 0 or the gateway's real or effective uid; the gid is 0 or the
   gateway's real or effective gid; or every uid of the range is held by a running tool of
   this gateway or owns a process (read from `/proc`), so two tools would share a uid.
6. A configured path is missing or not openable; a protected path lies beneath a read, write
   or exec root (or contains one).
7. Any fd >= 3 of the gateway is inheritable.
8. The OS is not Linux, or the arch is not x86_64 (the syscall table is x86_64 only):
   `BoundaryError::Unsupported`, with a message saying strict mode is unavailable here.

`Proxy::with_os_boundary` makes the boundary mandatory for that proxy: a refusal is reported on
stderr, audited, and `run` returns 126 without starting the server. There is no fallback path.

Consequence: strict mode needs a privileged gateway (root, or `CAP_SETUID`, `CAP_SETGID`,
`CAP_SYS_ADMIN`). An unprivileged gateway refuses. That is deliberate: a separate uid is part
of the boundary.

## Test plan

New files only, written and seen failing before the implementation.

- `crates/dos-exec/src/bin/dos-exec-probe.rs`: a fixture that performs one attack per argv
  and prints `OK` or `ERR <errno>`.
- `crates/dos-exec/tests/os_boundary_linux.rs` (`#[cfg(target_os = "linux")]`, `#[ignore]`,
  run as root by the CI job `os-boundary`; asserts euid 0 so it cannot pass vacuously). Real
  child under the boundary, each attempt must fail with `EACCES`/`EPERM`/`ENOSYS` (hardlink
  and rename also `EXDEV`, Landlock's documented code for a refused `Refer`):
  write the protected state dir and the audit log; truncate the audit log; read a secret file
  (mode 0644, so DAC alone would allow it); read a secret env var (absent); TCP to
  1.1.1.1:443 and to a listener on 127.0.0.1 in the gateway's netns; `execve /bin/sh`; ptrace
  attach to the gateway; open `/proc/<gateway>/mem`; write through a symlink, a hardlink and a
  rename out of the workdir; a descendant (re-exec of the probe) stays confined.
  Non-vacuity: under the boundary, writing and reading the workdir and writing stdout (the
  PEP channel) succeed; an unconfined control child performs the same attacks and they
  succeed.
- `crates/dos-exec/tests/os_boundary_refuse.rs` (Linux, unprivileged, in the normal matrix):
  uid drop and netns refuse when not root, and no child ran (marker file absent);
  overlapping protected/write roots refuse; a missing exec path refuses.
- `crates/dos-exec/tests/os_boundary_unsupported.rs` (not Linux): `spawn` refuses with
  `Unsupported`; `Proxy` with a boundary returns 126 and never starts the server.
- Unit tests for the status checks (Landlock `NotEnforced` / partial / no NNP refuse).
- CI: workflow `os-boundary.yml`, ubuntu-latest: prints kernel, LSMs and Landlock ABI; runs
  the refuse tests as the runner user; runs the ignored tests as root via
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E"`.
- Formal: `formal/os-boundary/Boundary.lean`: reachable effects of a confined process are a
  subset of effects issued via the PEP channel, under named kernel-enforcement hypotheses.
- Round 2 (RT37-1): `rt37_unix_socket.rs` (red team, unchanged), `os_boundary_capability.rs`
  (root: no socket of any family, fds exactly the PEP pipes, inotify/fanotify refused,
  distinct uids per concurrent tool and no cross-tool signal), `os_boundary_refuse_ids.rs`
  (unprivileged: gid and uid-range refusals), `tool_stderr.rs` (control characters), seccomp
  unit test `sockets_and_file_watches_are_refused`. The Lean model gains resource classes for
  pathname IPC endpoints and inherited descriptors, hypotheses matching ABI 3, and a
  counterexample showing the round-1 hypotheses did not exclude RT37-1.

## Trusted base

Stays trusted: the Linux kernel's enforcement of Landlock, seccomp-bpf, network namespaces,
credentials (uid/gid, DAC) and no_new_privs; the `landlock`, `seccompiler`, `nix` crates and
Rust std's `Command` (fork, setgroups, setgid, setuid, execve); the gateway process itself and
its PEP. Not trusted: the tool and everything it executes.

## Known limits (stated, not hidden)

- The exec allowlist is defence in depth: the allowed ELF loader can map any readable file
  (`ld.so /bin/sh`), and interpreters run arbitrary code anyway. The guarantee is that every
  descendant inherits all layers; a test checks a descendant stays confined.
- Read roots (`/usr`, `/lib*`, `/etc`, chosen device files) are readable; secrets must not
  live there. `/proc` is not readable.
- If std's `setgroups(0)` failed silently, the child keeps the gateway's supplementary groups;
  the CI test checks `/proc/<child>/status`.
- A uid counts as in use while any process owns it (read from `/proc`; a descendant that
  outlived its tool and an unreaped zombie count). Starts are serialised within one gateway
  process. Two gateway processes sharing one uid range can race (not covered: give each
  gateway its own range).
- Windows host, macOS: no enforcement (refuse). Kernel bugs, side channels (timing, cache,
  `/proc` metadata of other processes beyond read roots), and denial of service (CPU,
  memory) are not covered.
