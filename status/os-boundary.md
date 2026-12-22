# Status: OS-level boundary for tool processes (MEDIATION-01, gap E2E-56)

Branch `task/os-boundary`, draft PR #37 (https://github.com/Aliipou/decision-os/pull/37) to
`rust/integrate`. Design: `design/os-boundary.md` (commit 9d8d7a8, before any code).

## What changed

- `crates/dos-exec/src/boundary/` (new): `OsBoundary::spawn`. On Linux x86_64, on a throwaway
  thread: `unshare(CLONE_NEWNET)`; refuse if any gateway fd >= 3 lacks `FD_CLOEXEC` (read from
  `/proc/self/fdinfo`); Landlock (fs rights of ABI 3 as a hard requirement, every newer fs
  right, TCP bind/connect and scopes best effort; rules: read roots `/usr /lib* /bin /sbin
  /etc`, read-write workdir without execute, execute only the tool binary and the ELF loader,
  `/dev/null` rw, random devices r); seccomp (filter 1: `clone3` returns ENOSYS; filter 2:
  allowlist, EPERM otherwise, `socket`/`socketpair` only for AF_UNIX, `clone` without
  namespace flags); refuse unless the real uid is 0; spawn with `uid/gid`, `env_clear`, piped
  stdio, cwd = workdir. Config refusals: uid/gid 0, the gateway's own uid, relative program,
  missing paths, a protected path overlapping a read/write/exec root. Off Linux x86_64:
  `Unsupported`, "strict mode needs Linux on x86_64 ...".
- `crates/dos-exec/src/proxy.rs`: `Proxy::with_os_boundary`. Mandatory once set: a refusal is
  printed, audited (`<server>/os-boundary`, DENY, not executed) and `run` returns 126; the
  tool's stderr is relayed with a `[tool <server>]` prefix.
- No `unsafe` anywhere: `dos-exec` keeps `#![forbid(unsafe_code)]`; syscalls go through
  `landlock` 0.4.8, `seccompiler` 0.5.0, `nix` 0.32.0 (Linux-only dependencies, pinned `=`).
- Fixture `src/bin/dos-exec-probe.rs`; tests `tests/os_boundary_{linux,refuse,unsupported}.rs`;
  workflow `.github/workflows/os-boundary.yml`; `formal/os-boundary/Boundary.lean`.

## Evidence

CI job `os-boundary` on ubuntu-latest: kernel `7.0.0-1021-aws`, LSMs
`lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`, `kernel.yama.ptrace_scope = 1`,
`fs.protected_hardlinks = 1`, `kernel.apparmor_restrict_unprivileged_userns = 1`. Landlock
ABI enforced: **8** (printed by the test).

| Run | Commit | Result |
|---|---|---|
| https://github.com/Aliipou/decision-os/actions/runs/50936784074 | a897b16 (tests + stub) | failure: refusals 1 passed, 4 failed; root suite skipped |
| https://github.com/Aliipou/decision-os/actions/runs/50938328148 | ff0f385 (stub, root step always runs) | failure: refusals 1/5; root suite 0 passed, 10 failed |
| https://github.com/Aliipou/decision-os/actions/runs/50938701051 | 1256757 (implementation) | failure: refusals 5/5; root suite 9/10 (env control vacuous, see below) |
| https://github.com/Aliipou/decision-os/actions/runs/50939276762 | d98add6 | **success**: unit 4/4, refusals 5/5, root suite 11/11 |

The only refusal test passing on the stub, `unprivileged_gateway_refuses_and_runs_nothing`, then
accepted any error; it now asserts `Netns` (run 50939276762: "network namespace refused:
unshare(CLONE_NEWNET): EPERM").

Root suite (one real child per attack, as uid 65534; each must fail with EACCES/EPERM/ENOSYS,
link/rename also EXDEV; each has an unconfined control that succeeds, run as root):

| Test | Before | After |
|---|---|---|
| `allowed_actions_succeed_under_the_boundary` (workdir write/read, `/etc/hostname`, stdout) | FAILED | ok |
| `child_runs_as_the_tool_uid_without_supplementary_groups` | FAILED | ok |
| `writing_the_protected_state_dir_and_audit_log_fails` (write, create, truncate; files 0666) | FAILED | ok |
| `reading_a_secret_fails` (key 0644; gateway env var absent) | FAILED | ok |
| `network_egress_and_gateway_ports_fail` (1.1.1.1:443, 127.0.0.1 listener, [::1]:22, abstract UNIX) | FAILED | ok |
| `spawning_a_shell_or_a_dropped_binary_fails` (`/bin/sh`, binary copied into workdir) | FAILED | ok |
| `a_descendant_stays_confined` (re-exec, loader trick) | FAILED | ok |
| `ptrace_and_proc_mem_of_the_gateway_fail` (ptrace, `/proc/<pid>/mem`, `environ`) | FAILED | ok |
| `symlink_hardlink_and_rename_tricks_fail` | FAILED | ok |
| `proxy_runs_the_server_inside_the_boundary` (tools/call answered; server's write to the audit log has no effect) | FAILED | ok |
| `an_inheritable_gateway_fd_refuses_the_spawn` (added after run 50938701051) | n/a | ok ("fd 4 (.../audit.jsonl) is not close-on-exec") |

Refusals (unprivileged): `unprivileged_gateway_refuses_and_runs_nothing`,
`run_as_root_or_own_uid_refuses`, `protected_path_overlapping_an_allowed_root_refuses`,
`missing_paths_and_relative_programs_refuse`, `proxy_with_a_refused_boundary_never_starts_the_server`:
before 1/5, after 5/5. Each also checks that a marker file the tool would write is absent.

Windows (local, `cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-exec`): stub: 
`os_boundary_unsupported` 0 passed, 2 failed (the proxy ran the server: exit 0, not 126);
implementation: 2 passed, and the existing suites unchanged (unit 5, asks 1, core_audit 3,
proxy 26, all ok). Clippy clean for `x86_64-unknown-linux-gnu` and Windows;
`scripts/check-rust-policy.sh`: ok.

Lean (`formal/os-boundary/Boundary.lean`, checked with `lean +leanprover/lean4:v4.37.0` and
v4.36.0, the CI pin): main theorem `OsBoundary.confined_external_effects_via_pep`, under the
hypotheses of `Enforces` (`landlock_fs`, `seccomp_netns_net`, `seccomp_landlock_creds_proc`,
`seccomp_netns_ipc`, `inherit`). Axioms: v4.37.0 `[propext, Classical.choice]`, v4.36.0
`[propext]`; no `sorry`. Non-vacuity: `witness_pep_reachable`, `witness_unconfined_escapes`.

PR #37 checks at d98add6:
- rust-strict https://github.com/Aliipou/decision-os/actions/runs/50939487386 **success**:
  test on ubuntu, macos and windows, MSRV, doc, cargo-deny (new crates' licenses pass),
  cargo-audit, source policy, both fuzz smokes.
- formal https://github.com/Aliipou/decision-os/actions/runs/50939487610 **success**: lean
  (CI prints `OsBoundary.confined_external_effects_via_pep` depends on `[propext]`), kani.
- os-boundary https://github.com/Aliipou/decision-os/actions/runs/50939487655 **success**.
- protected-paths https://github.com/Aliipou/decision-os/actions/runs/50939487291 **failure,
  pre-existing**: "oracle/ differs from oracle-v1 (frozen)". The difference is
  `oracle/sluicegate-py/authgate-kernel/Cargo.lock` and is already in `rust/integrate`
  (`git diff --stat origin/rust/integrate HEAD -- oracle` is empty); PRs #35, #33, #29 and #28
  fail the same check.
- Python macOS jobs were still queued when this was written; unrelated to this change.

## Changes to my own new tests after the first green-path run (disclosed)

Run 50938701051 found two weaknesses in the tests I wrote; both were strengthened, not
relaxed: the env check used `CARGO_MANIFEST_DIR`, which sudo does not pass, so the control
said UNSET too (vacuous); it now picks a variable the test process has. The unprivileged
refusal now asserts `Netns` instead of any error. The implementation moved the fd check after
`unshare` so the netns refusal is the one exercised there (the runner leaks a non-CLOEXEC pipe,
fd 142, which the fd check refused first).

## NOT covered

- **Windows host and macOS**: no enforcement; strict mode refuses (tested on Windows). WSL2
  was not tested (WSL is broken on the dev machine); WSL2 needs a kernel with Landlock enabled
  and ABI >= 3 (6.2+); not verified.
- **Kernel bugs** in Landlock, seccomp, namespaces or credentials; **side channels** (timing,
  cache, `/proc` metadata); **denial of service** (CPU, memory, fork bombs: no cgroup limits).
- **The loader trick**: the allowed ELF loader can map any readable program (`ld.so /bin/sh`);
  what it runs stays confined (tested: the shell cannot write the audit log). Interpreters run
  arbitrary code anyway.
- **Read roots** (`/usr`, `/lib*`, `/bin`, `/sbin`, `/etc`) are readable by the tool.
- **Not wired into the gateway CLI** (`decision-os mcp-proxy`): only the `Proxy` API. Strict
  mode needs the gateway started as root; tools that need the network cannot run under it
  (no PEP-mediated egress proxy yet).
- **Inherited fds**: a non-CLOEXEC fd refuses the spawn; a gateway launched by a client that
  leaks fds (as the GitHub runner does) cannot use strict mode until it closes them.
- **aarch64**: refuses (syscall table is x86_64 only).
- **No red-team or verifier round yet** (repo process steps 3 to 5).
- Earlier uncommitted Windows low-integrity attempt found in the worktree was preserved on
  local branch `wip/os-boundary-win-2026-12-17` (66c7414), not reviewed, not part of this PR.
