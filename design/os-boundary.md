# OS boundary (theory gap B5)

The policy engine decides on the strings of a call. A tool that is allowed to run can
still do anything its OS identity can do, whatever its arguments said. The OS boundary
removes the one thing the gateway must never lose: a tool process cannot write the
protected files (policy, audit log and anchor, keys, approvals, learned choices) because
the OS refuses it, not because a string matched. It backstops the string-level
self-protection checks (PR #16, `docs/SELF-PROTECTION.md`).

## Mechanism

Crate `dos-osboundary` (the only crate with `unsafe`, all of it in `src/win.rs`, each
block commented). `Boundary { protected, writable, run_as }`:

- `prepare()` refuses a configuration where a protected root and a writable root overlap
  (either inside the other), then applies labels.
- `spawn(prog, args)` starts the child inside the boundary. Every failure refuses; there
  is no fallback to an unrestricted child.

### Windows

- Token: the gateway's own token through `CreateRestrictedToken` with
  `DISABLE_MAX_PRIVILEGE` (every privilege but `SeChangeNotify` removed) and
  `BUILTIN\Administrators` deny-only, then `TokenIntegrityLevel` = Low. The child starts
  with `CreateProcessAsUserW` (a restricted copy of the caller's own token needs no
  special privilege). Only the child's stdin, stdout and stderr are inherited
  (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
- Labels: each protected root gets an explicit mandatory label `S:(ML;OICI;NW;;;ME)`
  (Medium, no write up, inherited below a directory); each writable root is created and
  labelled Low (`S:(ML;OICI;NW;;;LW)`). A Low process cannot write a Medium object, so
  the protected files stay unwritable even when their DACL grants the user full control.
- Setting a label needs `WRITE_OWNER` on the object. The default home
  (`%USERPROFILE%\.decision-os`) grants it; a folder with a Modify-only ACL (for example
  a bare `D:\` folder) does not, and `prepare` then fails, so the gateway does not start.
- The gateway binary is not relabelled (it may live where we lack `WRITE_OWNER`); its
  implicit Medium label already refuses a Low writer.

### Linux (CI is the only signal; not run locally)

- `run_as = Some((uid, gid))`: the child runs as that uid/gid (needs a privileged
  gateway; the protected files must not be writable by that uid).
- Otherwise landlock (ABI v3, best effort): write access is handled and allowed only
  beneath the writable roots and `/dev`. The ruleset is applied on a throwaway thread
  that then spawns the child (landlock is per thread and inherited by children), so the
  gateway itself is not restricted. A kernel that does not enforce landlock refuses.
- Other Unix without `run_as`: refuses.

## Wiring

`dos_exec::Proxy::with_boundary(b)` (runs `prepare`); the proxy spawns through
`Boundary::spawn`. `dos-gateway::home_boundary(home, writable)` protects the gateway home;
`decision-os mcp-proxy` (the entry `install` writes) always uses it, with an optional
`--writable <dir>`. `decision-os proxy` (explicit file flags) and `GatewaySettings::from_home`
keep the boundary off: their files may live anywhere, and existing end-to-end tests
point the fake server's log into their temp dirs.

## Tests and evidence

- `crates/dos-osboundary/tests/boundary.rs` (Windows): a real `cmd.exe` child under the
  boundary fails to overwrite the protected `policy.toml` and fails to create a new file
  under the protected root; the control writes the allowed dir; without the boundary the
  same write succeeds; stdio round-trips through `sort.exe`; kill works. Overlap refusal
  runs on every OS.
- `crates/dos-exec/tests/os_boundary.rs` (Windows): the proxy with a boundary forwards an
  allowed `tools/call`, the fake server's write under the protected home has no effect;
  without the boundary the same call writes.
- Mutants (manual, each killed by `child_cannot_write_protected_file_but_can_write_allowed_dir`):
  M1 no Low integrity, M2 the caller's unrestricted token, M3 protected roots labelled Low.

## What this is not

- Not a sandbox for reads: a Low process can still read the user's files (no
  `NO_READ_UP`), including the audit key. Confidentiality of the key needs a separate
  identity (`run_as`) or a broker; open.
- Not network isolation, and not a limit on grandchildren beyond what they inherit (a
  child's children inherit the Low token / landlock domain, but no job object kills them).
- The Linux path is compiled and tested only in CI.
