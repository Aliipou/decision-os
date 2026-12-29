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

## Round 2: red-team finding RT37-1 (S1) and suspicions

**Finding.** A confined tool could `connect()` to any world-connectable pathname `AF_UNIX`
socket (seccomp allowed `socket(AF_UNIX)` + `connect`; the netns scopes only abstract names;
Landlock refuses pathname `connect` only from ABI 9; CI kernel ABI 8). Red-team test
`crates/dos-exec/tests/rt37_unix_socket.rs`, brought in **unchanged** (commit cd96d96, sha256
`1e3d6fc127dac1e55502883f2da75e0182777c8e6af2de1e24572aee7426a18d`, equal to
`origin/rt/os-boundary-37`), run by a new step of the `os-boundary` job. Red-team run:
https://github.com/Aliipou/decision-os/actions/runs/50969208036 ("confined output: OK
CONNECTED; accepted 0 -> 2").

**Fix (capability channel, no ambient authority).**
- seccomp refuses `socket`, `connect`, `bind`, `listen`, `accept`, `accept4`, `sendto`,
  `sendmsg`, `sendmmsg`, `recvmsg`, `recvmmsg`, `shutdown`, `get/setsockopt`,
  `getsockname`, `getpeername`, `inotify_*` (and `fanotify_*`, as before) with EPERM.
  `socketpair` only for `AF_UNIX` + `SOCK_SEQPACKET`, and `recvfrom`: std's
  `Command::spawn` on Linux reports exec errors over that pair (found by CI, run
  50971793763: every confined spawn failed EPERM when `socketpair` was refused). The pair is
  anonymous, cannot be bound or connected, and a seqpacket socket ignores destination
  addresses. A stream pair is refused (tested).
- The only channel to the PEP: the pipes at fd 0 (requests), 1 (replies), 2 (log), created
  by the gateway before confinement; no other descriptor is inheritable (spawn refuses).
  **Deviation from the brief**: pipes at 0-2, not a `socketpair` at a fixed fd: a fixed fd
  needs `dup2` in `pre_exec` (`unsafe`, dos-exec is `forbid(unsafe_code)`); pipes carry no
  `SCM_RIGHTS`; the unchanged red-team test reads the child's stdout as `ChildStdout`. Design
  section "Capability channel" explains.
- Tool gid must differ from the gateway's real and effective gid (Config refusal).
- Distinct uid per concurrent tool: `OsBoundary::uid_range(lo, hi)`. Under a start lock the
  first uid of the range that owns no process in `/proc` (running tool, surviving descendant,
  unreaped zombie) is used; none free refuses. Chosen over filtering `kill`/`tgkill` to the
  own process group because a filter cannot know the tool's pids at install time and
  `raise`/`abort` and shells need `tgkill`/`kill` on their own children; separate uids make
  the kernel refuse every cross-tool signal (and ptrace is refused anyway).
- Tool stderr: `proxy::tool_stderr_line` escapes C0 (incl. CR, TAB, ESC), DEL, C1, bidi
  controls and U+2028/2029 after the `[tool <server>]` prefix.
- Design: "no socket exit" overclaim removed; capability channel documented.
- Lean (`formal/os-boundary/Boundary.lean`): resource classes `ipcPath` (pathname IPC
  endpoint) and `inheritedFd`; operations carry a `Via` and kernel semantics `Reaches`;
  `Enforces` now states what ABI 3 enforces (`seccomp_no_sockaddr`, `seccomp_no_sysv`,
  `seccomp_no_watch`, `landlock_path`, `creds_pid`, `fd_world_inherited`,
  `inherited_only_pep`, `inherit`, `reach`); the old `landlock_fs` / `seccomp_netns_net` /
  `seccomp_netns_ipc` are gone. Theorems: `confined_external_effects_via_pep` (re-proved),
  `confined_permitted_not_world`, `reach_all_confined`, `rt37_connect_not_permitted`,
  `old_hyps_hold_yet_rt37_escapes` (round-1 hypotheses all hold of the RT37 kernel, yet a
  permitted confined op has a non-PEP external effect), `old_landlock_fs_refuted_by_rt37`,
  `strict_start_never_free`, `demo_enforces`, `witness_pep_reachable`,
  `witness_unconfined_escapes`, `witness_rt37_refused`. No sorry. Axioms (CI, Lean 4.36.0,
  run 50975395831): only `propext` or none.

**Tests first** (commit 89467d6, stubs only), red run
https://github.com/Aliipou/decision-os/actions/runs/50970583804: seccomp unit
`sockets_and_file_watches_are_refused` FAILED; `os_boundary_refuse_ids` 0/2 (Netns instead of
Config); `os_boundary_capability` 0/4 ("uids: A 61001 B 61001", inotify "OK", unixconnect
"OK"); `rt37_unix_socket` FAILED ("OK CONNECTED"). rust-strict red too:
https://github.com/Aliipou/decision-os/actions/runs/50970583825.

**Green** at 6602056 (code identical to 697d2d6):
- os-boundary https://github.com/Aliipou/decision-os/actions/runs/50975389985 (push) and
  https://github.com/Aliipou/decision-os/actions/runs/50975395871 (pull_request): unit 6/6,
  refusals 5/5, uid/gid refusals 2/2, root suite 11/11, capability 4/4 ("uids: A 61001 B
  61002", "kill A from another tool: ERR 1", "tool fds: [(0, pipe:[..]), (1, pipe:[..]), (2,
  pipe:[..])]", every socket attempt "ERR 1"), rt37 1/1 ("confined output: OK FAIL socket
  Operation not permitted; accepted 1 -> 1").
- formal https://github.com/Aliipou/decision-os/actions/runs/50975395831 success (axioms
  printed per theorem).
- rust-strict https://github.com/Aliipou/decision-os/actions/runs/50975395887 success: test on
  ubuntu, macos, windows; MSRV; doc; cargo-deny; cargo-audit; source policy; fuzz smokes.
- protected-paths https://github.com/Aliipou/decision-os/actions/runs/50975395940 failure,
  pre-existing only: "oracle/ differs from oracle-v1 (frozen)" (base drift, as in round 1).

**Disclosed changes to my own round-2 tests**: the fd test first read `/proc/<pid>/fd` with
`unwrap` on `read_link` (failed in the red run, before the fix existed); it now waits for the
probe image and prints an unreadable link instead of panicking: the assertion (exactly fds
0, 1, 2, all pipes) is unchanged. The seccomp unit test first listed `socketpair` and
`recvfrom` as refused; after CI showed std's spawn needs them, it asserts `socketpair` is
allowed only under its one AF_UNIX/SEQPACKET rule, and `recvfrom` is allowed. The round-1
unit test's check that `socket` is conditional was replaced by "refused outright".

**Red-team test is racy (not changed, reported).** `rt37_unix_socket.rs` samples `before`
after the `alive` run and expects `after == before`; the unconfined control's connection is
accepted by a 10 ms polling thread, so if the `alive` spawn is faster than that poll the
control's accept lands after `before` and the test fails although the confined tool did not
connect. Seen at 697d2d6: push run 50974200114 passed ("accepted 1 -> 1"), pull_request run
50974207235 failed ("confined output: OK FAIL socket Operation not permitted; accepted 0 ->
1"), same code. A diagnostic copy with timestamps (temporary branch, deleted) showed the
control accepted 5 ms after it finished. Suggested fix for the red team: wait until the
control connection is accepted before sampling `before`.

**Also found**: `formal.yml` takes the first line matching `^namespace ` as the namespace; a
wrapped comment line starting with "namespace" made it print axioms for `leave.*`, which
failed silently and the step passed (run 50974206863 printed nothing for Boundary.lean). Fixed
in the Lean file (6602056); the gate script itself is protected and unchanged, so the gap
remains for other files.

**rustfmt**: `rt37_unix_socket.rs` is not rustfmt-clean (one `assert!` line); kept unchanged
on purpose, so `scripts/gate-fast.sh` `cargo fmt --check` will flag it until the red team
reformats it.

## Round 3: red-team round 2 (RT37b-1..5)

**Tests brought in unchanged** (commit c417251): `rt37b_fd_check_toctou.rs`,
`rt37b_stderr_unbounded_line.rs`, `rt37b_gid_supplementary.rs`, `rt37b_uid_lockout.rs`,
`rt37b_stderr_bidi_alm.rs`, `rt37_unix_socket_v2.rs`, `rt37b_socketpair_and_proc_probe.rs`,
each sha256-equal to `origin/rt/os-boundary-37b` (c11074d). The red team's
`.github/workflows/rt37b.yml` was not copied (it runs only on the red-team branch and expects
FAIL); the `os-boundary` job runs every suite instead (commit ef08756). v2 runs in place of
v1; `rt37_unix_socket.rs` (v1) is in the repo, unchanged, no longer run (its polling accept
counter flaked, run 50974207235). Red-team evidence: runs 50978112709, 50978376813.

**Before** (this branch, ef08756, tests only):
https://github.com/Aliipou/decision-os/actions/runs/50980059530. v2 and the probe pass; all
five findings fail (`FAILED: rt37b_fd_check_toctou`, `rt37b_stderr_unbounded_line`,
`rt37b_gid_supplementary`, `rt37b_uid_lockout`; RT37b-5 both tests panicked). The red-team run
50978376813 shows the messages: "LEAK6", "RSS grew by 128 MiB", supplementary gid "OK", "no
free tool uid in 61101..=61102".

**After** (80a8b32): https://github.com/Aliipou/decision-os/actions/runs/50981709539 (push)
and 50981718446 (pull_request), every step green. Log lines:

| Finding | Fix | After |
|---|---|---|
| RT37b-1 (S1) fd TOCTOU | the child execs the launcher `dos-confine-launch` first (by descriptor); it closes every fd >= 3, checks ids and groups, execs the tool. `check_fds` kept | `tool wrote into the gateway's descriptors: ""` (spawned, not refused: the race was exercised) |
| RT37b-2 (S2) stderr unbounded | `relay_tool_lines`: 8 KiB read buffer, 64 KiB per line, rest dropped and counted, marker | `gateway RSS grew by 0 MiB for 128 MiB of newline-free stderr` |
| RT37b-3 (S3) supplementary gid | `plan` refuses a gid in `getgroups()`; launcher refuses any supplementary group but its gid | `the tool gid 4242 is a supplementary group of the gateway`; control `ERR 13` |
| RT37b-4 (S2) uid lockout | tools recorded (uid, pid, start time); uids of ended tools reclaimed (launcher `reap` as the uid: `kill(-1, SIGKILL)`); by the proxy when its tool ends, by `spawn` when the range is exhausted | `honest tool: started` |
| RT37b-5 (S3) sanitiser | allow-list `shown_as_is`; Cf (whole format blocks), controls, separators, non-ASCII spaces, private use, noncharacters escaped | both pass; `checked 137721 code points` against `unicodedata 16.0.0` |

RT37b-1 option: (c), a launcher binary, safe Rust, `#![forbid(unsafe_code)]`, 171 lines,
**zero `unsafe`**. Options (a) and (b) need `pre_exec` (`unsafe`); the workspace forbids it
and `check-rust-policy.sh` requires every crate to inherit that, so (b) would mean changing a
gate or hiding a crate from it. Design: "Round 3" in `design/os-boundary.md`.

New tests (mine): `confine_launch.rs` (launcher directly: unprivileged it refused with
"supplementary group 4 present", the runner user's groups; as root that test skips because the
root suites cover it; wrong ids and `reap` as root or another uid exit 126),
`stderr_relay_bound.rs`, `stderr_unicode_cf.rs`. Local: `cargo clippy -p dos-exec
--all-targets --target x86_64-unknown-linux-gnu -- -D warnings` and the Windows host build:
`Finished`, no warnings; the Windows-runnable stderr tests pass (`checked 137721 code
points`, Python 3 `unicodedata` 15.1.0).

Lean (`formal/os-boundary/Boundary.lean`), new: `close_step_inherited_only_pep`,
`inherited_only_pep_by_construction`, `EnforcesR3`, `EnforcesR3.toEnforces`,
`confined_external_effects_via_pep_r3`, counterexample
`snapshot_check_passes_yet_rt37b_inherits` and `snapshot_spawn_refutes_inherited_only_pep`,
`rt37b_race_closed`, `demoR3_enforces`, `witness_r3_pep_inherited`,
`witness_r3_pep_reachable`. Lean 4.36.0 locally, `#print axioms` as in `formal.yml`: none, or
`[propext]` only (`confined_external_effects_via_pep_r3`). Existing theorems unchanged.
CI formal (80a8b32): https://github.com/Aliipou/decision-os/actions/runs/50981718463, lean and
kani success, the same axiom lines. rust-strict (8c8bce5, same code as 80a8b32):
https://github.com/Aliipou/decision-os/actions/runs/50982511683, every job green on ubuntu,
windows and macos (macos re-run, attempt 2: attempt 1 and the 80a8b32 run were cancelled
with 0 steps, no runner). Before the fix, rust-strict on ef08756 failed only on macos with the
RT37b-5 tests (run 50980059486), which run on every OS. protected fails only on the base's oracle-v1 drift
("oracle/ differs from oracle-v1 (frozen)"), as before.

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
- **Inherited fds**: a non-CLOEXEC fd present at the check still refuses the spawn (defence
  in depth); a gateway launched by a client that leaks fds (as the GitHub runner does) cannot
  use strict mode until it closes them. One opened after the check is closed by the launcher.
- **The launcher's correctness is tested, not proved**: no refinement from
  `dos-confine-launch.rs` to `inheritedClosed` in the Lean model. The close loop stops at the
  hard `RLIMIT_NOFILE` (65536 on the CI runner, printed by the job): a descriptor above it can
  exist only if the gateway lowered its own hard limit after opening it (not checked). Hard
  limit above 2^24 refuses. The direct unprivileged launcher test took its refusal branch on CI
  (runner groups); the fd close itself is shown by `rt37b_fd_check_toctou` as root.
- **Packaging**: `dos-confine-launch` must be installed beside the gateway executable (or set
  with `OsBoundary::launcher`); no installer does that yet.
- **uid reclaim**: raw `OsBoundary::spawn` callers get leftovers killed only when the range is
  exhausted (the unchanged RT37b-4 test requires the leftovers to be alive after the tools
  were reaped); the proxy kills them when its tool ends. A gateway reclaims only uids of
  tools it started. If the reaper is killed by a leftover (same uid), the gateway falls back
  to killing each pid of the uid it finds in `/proc` as root, which has a pid-reuse window.
  No cgroup: no CPU/memory limits; cgroup v2 `cgroup.kill` was not used (needs placement
  before exec: `clone3(CLONE_INTO_CGROUP)` or root in the child).
- **Sanitiser**: the Cf list is Unicode 15.1 widened to whole format-only blocks; a future Cf
  character outside those blocks would pass until the list is updated (CI compares with the
  runner's `unicodedata`, 16.0.0 now, and fails then). Unassigned code points are not
  escaped (no Unicode table in the crate).
- **aarch64**: refuses (syscall table is x86_64 only).
- **Round 3 is not yet re-reviewed**: a fresh red-team and verifier are still to run.
- **10-point bar (MASTERPIECE-BAR)**: not met (round 3 unchanged in this respect, except that
  `inherited_only_pep` is now a theorem from the modelled close step, not a hypothesis).
  Met: 1 spec (Lean model, round 3), 4 no holes
  (no sorry, standard axioms; lean4checker not run), 6 non-vacuous (`demo_enforces`,
  witnesses). Not met: 2 refinement and 3 second method (no Aeneas/Verus link from the Rust
  to the model; the hypotheses are tested, not proved), 5 mutants of the boundary logic not
  run, 7 no CI rule that a change to `boundary/` requires a proof re-run beyond `formal`
  running on every PR, 8 no single pinned reproduce command for the formal + root tests, 9
  not composed into `no_unauthorized_effect`, 10 not independently reviewed.
- **Two gateway processes sharing one uid range** can race on the same free uid (starts are
  serialised only within one process). Give each gateway its own range.
- **The anonymous `socketpair(AF_UNIX, SOCK_SEQPACKET)`** is allowed (std's spawn); it gives no
  name, but it is socket surface in the kernel.
- **Landlock ABI 9 pathname-socket scoping** is not used (CI kernel is ABI 8); seccomp is the
  only layer against pathname sockets, DAC the second.
- Earlier uncommitted Windows low-integrity attempt found in the worktree was preserved on
  local branch `wip/os-boundary-win-2026-12-17` (66c7414), not reviewed, not part of this PR.

## Round 4 (2026-12-26): agent mode, CLI wiring, shipped launcher

Branch brought up to date: merge commit `022a69c` (`origin/rust/integrate` at `ad3bda0`; one
conflict, `docs/PROJECT.md`, both entries kept; Boundary.lean theorem count corrected to 21).

**Red-team findings**: every finding on `origin/rt/os-boundary-37` (RT37-1) and
`origin/rt/os-boundary-37b` (RT37b-1..5) was already fixed in rounds 2-3; their tests are in
this branch sha256-equal to the red-team branches (checked 2026-12-25: `rt37_unix_socket.rs`
1e3d6fc1..., `rt37_unix_socket_v2.rs` f308dbc3..., `rt37b_fd_check_toctou.rs` fe723b4a...,
`rt37b_gid_supplementary.rs` 645a7237..., `rt37b_socketpair_and_proc_probe.rs` c4e4a928...,
`rt37b_stderr_bidi_alm.rs` 8cb17944..., `rt37b_stderr_unbounded_line.rs` 5d318339...,
`rt37b_uid_lockout.rs` 92f6afc7...). No newer red-team branch exists on origin (no `rt/*os-boundary*`
ref after 2026-12-22). Nothing new to fix.

**New** (design: "Agent mode and CLI" in `design/os-boundary.md`, with the per-platform table):
- `dos_exec::boundary::AgentBoundary` (Linux x86_64: `linux_agent.rs`; Windows:
  `windows_agent.rs`; elsewhere `Unsupported`), `EgressTarget`, `AgentRun`.
- Agent seccomp allowlist (`seccomp::agent_allowlist`): tool allowlist + socket I/O, `socket`
  only `AF_INET/6` x `SOCK_STREAM/DGRAM`, `socketpair(AF_UNIX)`, `ioctl` except
  `TIOCSTI`/`TIOCLINUX`, inotify, `memfd_create`, `pidfd_open/send_signal`.
- Netlink `RTM_NEWLINK` brings up `lo` in the agent's namespace (safe Rust via `nix` `socket`
  and `net` features; adds `memoffset` 0.9.1 to Cargo.lock); the gate binds the egress
  listeners there and relays from its own namespace (at most 64 relayed connections).
- `boundary::config`: JSON for the tool and agent boundaries; unknown keys refuse.
- CLI: `mcp-proxy --os-boundary` / `<home>/os-boundary.json`, `proxy --os-boundary`,
  `confine-agent`.
- Launcher moved to `dos_exec::confine_launch` (unchanged logic); binaries
  `dos-confine-launch` (dos-exec) and `decision-os-confine-launch` (dos-cli, installed beside
  `decision-os` by `cargo install`); the boundary looks for both names.
- Probe fixture: `raw`, `euid`, `tcpecho`; off Linux `read`, `tcp`, `sleep`, `exec`.
- Tests (new files only): `agent_confine_linux.rs` (root, CI), `agent_confine_windows.rs`,
  `os_boundary_config.rs`, `boundary/agent_unit_tests.rs`, `crates/dos-cli/tests/os_boundary_cli.rs`.
- Workflow `os-boundary.yml`: config tests, the agent attack suite as root, the CLI suite.

**Evidence** (GitHub Actions, ubuntu-latest, kernel 7.0, Landlock ABI 8 enforced, printed):
- os-boundary at 9d96d4c (code commit b775eae + an empty merge of the remote branch):
  https://github.com/Aliipou/decision-os/actions/runs/52409974550 (push) and 52409976359
  (pull_request), every step green, including the earlier suites (tool boundary 11/11,
  capability, RT37 v2, RT37b 1-5) and the new ones:
  - `agent_confine_linux` as root: `8 passed; 0 failed` (`a_setuid_binary_gains_nothing`,
    `allowed_actions_succeed_for_the_confined_agent`,
    `configurations_that_cannot_hold_refuse_and_start_nothing`, `egress_reaches_only_the_gate`,
    `ptrace_of_the_gate_fails`, `raw_socket_and_direct_internet_fail`,
    `reading_the_gate_token_file_fails`, `writing_the_policy_file_fails`); each attack also has
    an unconfined control in the same test that must succeed (same uid: token read, 1.1.1.1:443,
    setuid gives `euid=0`, policy write, upstream port, pathname socket; root: raw socket,
    ptrace of a victim).
  - `os_boundary_cli` unprivileged: `6 passed; 0 failed`.
- At e4749e2 (theorem floor + rustfmt of three red-team files): os-boundary
  https://github.com/Aliipou/decision-os/actions/runs/52411552452 and 52411557810 success;
  formal https://github.com/Aliipou/decision-os/actions/runs/52411557827 success (it failed at
  9d96d4c, run 52409976350: "formal/os-boundary/Boundary.lean has no theorem floor", a gate
  that came with the merge; floor 21 added). protected at 9d96d4c failed only on `cargo fmt`
  of three unchanged red-team files (run 52409976300; clippy, workspace tests, conformance and
  protected paths ok); fixed by a formatting-only commit.
- Red run: the tests-only commit 7e470fb was not run on its own (it does not compile without
  the API: the new tests reference `AgentBoundary`); there is no CI evidence of the tests
  failing against a stub.
- Local: `cargo clippy -p dos-exec --all-targets --target x86_64-unknown-linux-gnu -- -D
  warnings` found 5 lint errors (doc line starting with `>=`, two redundant casts), fixed
  before commit; the re-run and the Windows tests were not run locally (disk full, owner rule:
  builds in CI only). Windows code is covered by rust-strict's windows job.

**NOT covered (round 4)**: agent mode is TESTED, not modelled in Lean (10-point bar points 2, 3,
5, 9, 10 not met for it); Windows reads and network are not confined; the model API key, MCP
servers started inside the agent's sandbox and the gate's own model proxy are outside this PR
(see the design's limits); no fresh red-team or verifier round yet.
