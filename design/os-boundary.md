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
| 2 | tool -> gateway | log lines, re-emitted by the gateway as `[tool <server>] ...`, at most 64 KiB per line (the rest is dropped and counted), every character outside an allow-list escaped (`proxy::tool_stderr_line`, round 3) |

The three are anonymous pipes the gateway creates before confinement (close-on-exec in the
gateway, installed at 0-2 in the child by std's `Command`). No other descriptor reaches the
tool: since round 3 the child execs the trusted launcher first, which closes every fd >= 3
before it execs the tool (see "Round 3"). The round-2 check (the spawn refuses if any
gateway fd >= 3 lacks `FD_CLOEXEC`, `BoundaryError::InheritableFd`) stays as defence in
depth. The CI test reads `/proc/<tool>/fd` and finds exactly `0 1 2`, all `pipe:[...]`.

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

### Round 3 (RT37b): post-fork descriptor close, stderr bound, groups, uid reclaim, sanitiser

**RT37b-1 (S1), descriptor TOCTOU.** The round-2 check lists `/proc/self/fd` once, before
Landlock, seccomp and the fork. Another gateway thread that opens a descriptor without
close-on-exec after the check and before the fork hands it to the tool (CI run 50980059530:
"tool wrote into the gateway's descriptors: LEAK6"). A writable inherited descriptor
bypasses Landlock, which checks at open time. The fix must close the descriptors **in the
child, after the fork**, so that no snapshot is involved.

Approaches considered:

1. *`close_range(3, ~0, CLOSE_RANGE_CLOEXEC)` in a `Command::pre_exec` hook*, directly or in
   a tiny crate with one audited `unsafe` block. Smallest code (about 10 lines), but
   `pre_exec` is `unsafe` and the closure runs between fork and exec in a multi-threaded
   process (async-signal-safety obligations). The repository forbids it mechanically: the
   workspace sets `unsafe_code = "forbid"`, `scripts/check-rust-policy.sh` requires every
   crate under `crates/` to inherit that lint, and the guard hook refuses
   `#[allow(unsafe_code)]`. Taking this route means changing a gate script (protected) or
   placing a crate outside `crates/` to escape the check. Rejected.
2. *A launcher binary, `dos-confine-launch`, that the confined child execs first* (chosen).
   It is a fresh single-threaded process image, so ordinary safe Rust is enough: its first
   action closes every fd from 3 to the hard `RLIMIT_NOFILE` (`nix::unistd::close`; EBADF is
   ignored, any other error refuses), then it checks that its real and effective uid and gid
   are the ones it was told and that it holds no supplementary group but its own gid, then it
   execs the tool. 170 lines, `#![forbid(unsafe_code)]`, **zero `unsafe`**. The descriptors
   it inherited are open only inside this trusted code; the tool never sees them.

Choice: 2, the smallest trusted surface that can be built here: no `unsafe` anywhere, and the
code between fork and tool is a short, reviewable program instead of a closure that runs in a
forked copy of the multi-threaded gateway. Costs: one extra `execve` per tool start, and a
close loop up to the hard limit (the loop refuses if that limit is above 2^24; the CI job
prints the runner's limits). The gateway runs the launcher **by descriptor**
(`/proc/self/fd/N`, the file opened close-on-exec before confinement): the tool uid does not
need search permission on the launcher's directory, and the file that was checked is the
file that runs. The launcher must be owned by root or by the gateway executable's owner,
executable by others, and writable by nobody else; otherwise the spawn refuses. Default
location: beside the gateway executable (for a cargo test binary in `deps/`, one directory
up); `OsBoundary::launcher(path)` sets it. Lean: the close step is in the model
(`inheritedClosed`), `inherited_only_pep` becomes the theorem
`inherited_only_pep_by_construction` for every table the fork may copy, and
`snapshot_spawn_refutes_inherited_only_pep` records that the round-2 snapshot spawn does not
satisfy it.

**RT37b-2 (S2), unbounded stderr line.** The relay read lines with `BufRead::split`, which
buffers a line until its newline: 128 MiB without a newline grew the gateway by 128 MiB. Now
`proxy::relay_tool_lines` reads into a fixed 8 KiB buffer and keeps at most 64 KiB
(`MAX_TOOL_STDERR_LINE`) of the current line; the rest is dropped and counted, and the line is
emitted with `[decision-os: line truncated, N bytes dropped]`. Memory per tool is bounded by
72 KiB by construction.

**RT37b-3 (S3), supplementary groups.** `plan` now also refuses a tool gid that is one of
the gateway's supplementary groups (`getgroups`). std's spawn calls `setgroups(0)` when it
drops to the tool uid but ignores `EPERM`; the launcher therefore refuses to exec the tool if
any supplementary group other than its own gid is present, so the post-condition is checked,
not assumed.

**RT37b-4 (S2), uid lockout.** A tool that leaves a background process holds its uid after it
has exited; with N uids, N such tools locked the gateway out (every later start refused). A
uid is still never handed out while any process owns it (the `/proc` check stays). New: the
gateway records each tool it starts (uid, pid, and the pid's start time, so a reused pid is
not mistaken for it). A tool whose own process has ended has its uid **reclaimed**: the
launcher runs in `reap` mode as that uid (never as root; it checks) and calls
`kill(-1, SIGKILL)` until no live process of the uid is left. As the uid with no
capabilities, `kill(-1)` reaches exactly the processes whose real or saved uid is that uid,
all in one call, with no pid that could be reused between a lookup and the kill. If the
reaper itself is killed (it runs as the same uid as the leftovers), the gateway falls back to
killing each process of the uid it finds in `/proc` (residual: pid reuse within that
window). When: the proxy reaps as soon as its tool has ended (`reap_ended_tools` after
`finish`), and `spawn` reaps the ended tools of the range when the range is exhausted. A raw
`OsBoundary::spawn` caller that keeps leftovers alive by design therefore keeps them until
the uid is needed.

Approaches for the kill: per-tool cgroup v2 with `cgroup.kill` was preferred by the brief,
but the tool must be placed into the cgroup before it runs, which needs either
`clone3(CLONE_INTO_CGROUP)` (not exposed by std; `unsafe`) or a write to `cgroup.procs` in
the child before exec as root (the child has already dropped to the tool uid when the
launcher runs, and a delegated cgroup needs root-owned setup per uid). Killing by uid is
equivalent here because the uid is exclusive to one tool, and needs no extra privilege or
`unsafe`. `PR_SET_CHILD_SUBREAPER` would keep the launcher alive as a parent; the tool runs as
the same uid and could kill it, so it buys nothing over the uid kill.

Sizing the uid range: one uid per concurrently running tool, plus one per ended tool whose
leftovers have not been reclaimed yet. Since the proxy reclaims at the end of every tool and
`spawn` reclaims on exhaustion, `max concurrent tools + 1` is enough; the range must be
exclusive to one gateway process (uids nothing else uses, never 0, never the gateway's).

**RT37b-5 (S3), sanitiser.** The deny-list missed U+061C and the tag characters
U+E0000..E007F. It is now an allow-list (`proxy::shown_as_is`): printable ASCII, and any other
character that is not a control (C0, DEL, C1), not whitespace (line and paragraph
separators, non-ASCII spaces), not a format character (general category Cf, Unicode 15.1,
widened to the whole format-only blocks U+13430..1345F and U+E0000..E0FFF), not an invisible
filler or variation selector, not private use and not a noncharacter. Everything else is
escaped as `\u{..}`. CI checks every Cc, Cf, Zl, Zp, Co and non-ASCII Zs code point of the
runner's Python `unicodedata` against it (`stderr_unicode_cf.rs`).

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
   empty or contains 0 or the gateway's real or effective uid; the gid is 0, the gateway's
   real or effective gid, or one of its supplementary groups; or every uid of the range owns
   a process (read from `/proc`) after the uids of ended tools were reclaimed, so two tools
   would share a uid.
6. A configured path is missing or not openable; a protected path lies beneath a read, write
   or exec root (or contains one).
7. Any fd >= 3 of the gateway is inheritable at the check (defence in depth; the launcher
   closes the rest in the child).
9. The launcher is missing, not a regular file, owned by someone other than root or the
   gateway executable's owner, writable by group or others, or not executable by others
   (`BoundaryError::Config`). In the child, the launcher exits 126 before the tool runs if
   closing a descriptor fails, the hard `RLIMIT_NOFILE` is above 2^24, its uid or gid is not
   the expected one, or a supplementary group other than its gid is present.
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
- Round 3 (RT37b): the red-team tests `rt37b_*.rs` and `rt37_unix_socket_v2.rs` unchanged
  (v2 runs in place of the racy v1, which stays in the repo), `confine_launch.rs` (the
  launcher run directly, unprivileged and as root: an inherited non-close-on-exec pipe never
  reaches the tool, wrong ids refuse, `reap` refuses root and other uids),
  `stderr_relay_bound.rs` (128 MiB line truncated, cap per line), `stderr_unicode_cf.rs`
  (allow-list against `unicodedata`), and the Lean round-3 theorems.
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
Rust std's `Command` (fork, setgroups, setgid, setuid, execve); the launcher
`dos-confine-launch` (safe Rust, no `unsafe`); the gateway process itself and its PEP. Not trusted: the tool and everything it executes.

## Known limits (stated, not hidden)

- The exec allowlist is defence in depth: the allowed ELF loader can map any readable file
  (`ld.so /bin/sh`), and interpreters run arbitrary code anyway. The guarantee is that every
  descendant inherits all layers; a test checks a descendant stays confined.
- Read roots (`/usr`, `/lib*`, `/etc`, chosen device files) are readable; secrets must not
  live there. `/proc` is not readable.
- If std's `setgroups(0)` failed silently, the launcher refuses to exec the tool (round 3).
- A uid counts as in use while any process owns it (read from `/proc`; a descendant that
  outlived its tool and an unreaped zombie count). Starts and reclaims are serialised within
  one gateway process. Two gateway processes sharing one uid range can race, and a gateway
  only reclaims uids of tools it started itself (not covered: give each gateway its own
  range). If the gateway is pid 1 of a container, orphans it never waits for stay zombies
  and keep their uid busy (fail closed).
- Windows host, macOS: no enforcement (refuse). Kernel bugs, side channels (timing, cache,
  `/proc` metadata of other processes beyond read roots), and denial of service (CPU,
  memory) are not covered.

## Agent mode and CLI (round 4, 2026-12-26)

Owner goal: the **agent process itself**, not only the tool processes it reaches through the
gate, cannot reach credentials or the network except through the gate.

### CLI

- `decision-os mcp-proxy ... --os-boundary <file.json>`; without the flag, `<home>/os-boundary.json`
  if it exists. Once configured the boundary is mandatory: a refusal is audited
  (`<server>/os-boundary`, DENY) and exits 126 without starting the server; a file that cannot
  be read or parsed exits 2. The gateway home is always added as a protected path. Because the
  home file turns it on, servers wrapped by `decision-os install` are confined without any
  change to the clients' configs.
- `decision-os proxy ... --os-boundary <file.json>`: the key file, the audit log and the policy
  are added as protected paths.
- `decision-os confine-agent [--config <file.json>] [--uid N --gid N] [--workdir D] [--write D]...
  [--read P]... [--exec P]... [--protect P]... [--egress PORT=ip:port|unix:/path]... [--env K=V]...
  [--launcher P] [--home <gate home>] -- <agent command...>`: starts the agent confined, prints
  what this platform enforces, waits, kills what the agent left running under its uid, and exits
  with the agent's code (126 if the confinement refused; no agent process ran).
- JSON schema (`crates/dos-exec/src/boundary/config.rs`): unknown keys, wrong types and missing
  required keys refuse.
- Shipping: `dos-cli` builds `decision-os-confine-launch` (the same `dos_exec::confine_launch`
  code as dos-exec's `dos-confine-launch`; a different file name avoids a workspace output-name
  collision), so `cargo install --path crates/dos-cli` puts it beside `decision-os`, where the
  boundary looks first (then `dos-confine-launch`). The same ownership/mode checks apply to both.

Typical Linux use (the gate runs as root; the model proxy holds the API key, see limits):

```
sudo decision-os confine-agent --home /home/u/.decision-os --uid 61500 --gid 61500 \
     --workdir /home/u/project --write /home/u/.agent-state \
     --egress 8788=127.0.0.1:8788 --env ANTHROPIC_BASE_URL=http://127.0.0.1:8788 \
     -- /usr/local/bin/agent
```

### What each platform enforces

| Property | Linux x86_64 (`confine-agent`) | Windows (`confine-agent`) | macOS, Linux aarch64 |
|---|---|---|---|
| Read the gate's token/key files | **refused**: Landlock (only system roots, `/proc`, workdir, extra roots readable; protected paths may not overlap any) + separate uid | **NOT enforced**: a Low integrity process reads what the user can read | refuses to start |
| Write the policy file / gate home | **refused**: Landlock + uid | **refused**: no-write-up (Medium objects) | refuses to start |
| Network | **refused** except the gate: own network namespace; only `127.0.0.1:<egress port>` is listened on, by the gate, relayed to the gate's own socket; seccomp allows only `AF_INET/6` stream/dgram sockets (no raw, packet, netlink, `AF_UNIX` socket); Landlock TCP connect only to the egress ports (ABI >= 4) | **NOT enforced**: Low has full network access; an `--egress` configuration refuses so nobody believes otherwise | refuses to start |
| Pathname/abstract UNIX sockets (D-Bus, docker.sock, gate sockets) | **refused**: no `socket(AF_UNIX)` (only anonymous `socketpair`) | not enforced (named pipes, AF_UNIX reachable by DAC) | refuses to start |
| setuid binaries | **no gain**: `no_new_privs` | n/a (UAC elevation still prompts the user) | refuses to start |
| ptrace / memory of the gate | **refused**: seccomp (no ptrace, `process_vm_*`), uid, Landlock scoping, Yama | **refused**: process objects are no-read-up/no-write-up for Low | refuses to start |
| Terminate/signal the gate | **refused**: uid; Landlock signal scope (ABI >= 6) | **refused** (no-write-up on the process) | refuses to start |
| Terminal injection into the user's shell | **refused**: seccomp refuses `ioctl(TIOCSTI)` and `TIOCLINUX` | not enforced | refuses to start |
| Environment secrets | cleared (only `TERM`, `COLORTERM`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ` pass, plus `--env`) | cleared except a fixed list of non-secret system variables, plus `--env` | refuses to start |
| Kernel attack surface | seccomp allowlist (io_uring, bpf, userfaultfd, keyctl, mount, namespaces refused) | not reduced | refuses to start |

Windows mechanism (no `unsafe`, no Win32 bindings): a process starts at the lower of its
parent's integrity level and its executable's mandatory label, so the gate copies the agent
`.exe` into a fresh directory, labels it Low with the in-box `icacls.exe`, checks the label and
runs the copy; children inherit Low. The workdir and `--write` roots are labelled Low
(inheritable) so the agent can work there; a protected path that already carries a Low label
refuses. AppContainer and restricted tokens (which would also confine reads and network) need
`CreateProcess` with security attributes, i.e. Win32 FFI and `unsafe`, which the workspace
forbids: not done.

### Agent-mode limits (stated, not hidden)

- **Tools that need the network cannot run confined yet** (tool mode): the tool profile has no
  socket at all and no egress relay; there is no PEP-mediated egress proxy for tools.
- **The agent's own network** is only what `--egress` maps. The relay is a plain TCP/UNIX
  byte relay to a gate socket the operator names; it does not inspect traffic. Pointing an
  egress port at an arbitrary internet address defeats the purpose; point it at the gate's
  own listeners (`decision-os model-proxy`, the SSH ForceCommand gate). No DNS inside: the agent
  must use the gate's URL (e.g. `ANTHROPIC_BASE_URL`, `HTTPS_PROXY`).
- **The model API key**: if the agent needs it in `--env`, the agent holds it. Keeping it out of
  the agent needs the model proxy to inject it (Wave 2 item, not done here).
- **MCP servers the agent starts** run inside the agent's confinement as the agent's uid. A
  `decision-os mcp-proxy` started there cannot read the gate home (protected): the gate must run
  outside and be reached through an egress port (the T2 SSH ForceCommand mode). Not wired here.
- **No TCP bind** for the agent where Landlock ABI >= 4 (local dev servers inside the agent
  fail); UDP and binds on older kernels stay inside the empty namespace.
- `inotify` is allowed for the agent (file watchers): it reveals events only on files it can
  read. `/proc` is readable: other processes' command lines and metadata are visible (not their
  memory, environment or descriptors).
- Read roots (`/usr`, `/lib*`, `/bin`, `/sbin`, `/etc`) are readable and executable; secrets must
  not live there. The workdir is writable and executable (agents run scripts); every program
  started stays confined.
- One agent uid per agent: a uid already owning a process refuses. The gate kills everything
  left under the uid when the agent ends.
- Needs root (or `CAP_SYS_ADMIN`, `CAP_SETUID`, `CAP_SETGID`) for the gate: `sudo decision-os
  confine-agent`. The gate process (root) is trusted, as is the relay code.
- Windows: reads and network are not confined (table above); only `.exe` agents (a copy runs,
  so an agent needing DLLs beside its exe may fail to start: refuse is not guaranteed then, a
  load failure is); Low labels persist on the workdir after the run.
- Kernel bugs, side channels, denial of service (no cgroup limits), Landlock ABI 9 pathname
  socket scoping not used (seccomp refuses `AF_UNIX` sockets instead).
- **Not proved**: the Lean model (`formal/os-boundary/Boundary.lean`) covers the tool profile
  only; agent mode is TESTED (CI attack tests), not modelled.
