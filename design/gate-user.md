# Design: gate-user (take the credential away from the agent)

## Goal

An earlier run showed the agent going around the gate: with the gate running, the agent read
the cloud token itself, called the backend directly, and deleted all 91 test files. The gate's
log showed only a DENY, because the gate never saw the call that did the damage.

Policy cannot fix this. The agent must not be able to reach the effect at all except through
the gate. On Linux that means an OS boundary:

- the gate runs as user `dos-gate`, the agent as `dos-agent` (no sudo, not in `docker`);
- the upstream token, the audit and kernel signing keys, the policy and the audit log are
  readable only by `dos-gate` (0600 files in 0700 directories; the token is root-only at rest
  and reaches the gate only through systemd `LoadCredential=`);
- the agent gets one thing: a unix socket, group `dos-agent`, mode 0660;
- the gate's own upstream token has the smallest scope the backend offers;
- old tokens (any the agent ever saw) are revoked at the backend.

Done means: on a real Linux host with real systemd (GitHub Actions `ubuntu-latest`), running
`scripts/close_bypass.sh` with the attacks below run as `dos-agent` leaves all 91 files every
time, and a control run (the agent given the token) deletes all 91, which shows the harness
can see a deletion.

Out of scope: a destructive call hidden in a read-named tool (`DROP` inside
`query_database`) is task T1. Windows and macOS are not covered.

## How the gate is started

`decision-os mcp-proxy --home <dir> --client <id> --server <name> --path trusted -- <server
command>` (`crates/dos-cli/src/lib.rs`) proxies its own stdin and stdout to the server it
spawns. There is no `LISTEN_FDS` support in the binary.

### Approach 1: add `LISTEN_FDS` (socket activation with `Accept=no`)

The gate would take the listening socket from fd 3 and serve each connection itself. Taking
fd 3 as a `UnixListener` needs `FromRawFd::from_raw_fd`, which is `unsafe`; the workspace sets
`unsafe_code = "forbid"`. A crate such as `listenfd` hides the same `unsafe`. It also needs a
multi-connection server loop in the MCP proxy, which today runs one session per process.

### Approach 2: inetd-style activation (`Accept=yes`), no code change (chosen)

systemd accepts each connection and starts one `dos-gate@<n>.service` instance with the
connected socket as its stdin and stdout (`StandardInput=socket`, `StandardOutput=socket`).
The existing `mcp-proxy` binary runs unchanged, one session per connection, exactly as it
runs under an MCP client. Cost: one process (and one MCP server child) per connection, which
is the current model anyway. Several instances share the home; the audit lock
(`locks/audit.lock`) and the sqlite spent store already serialize them.

Chosen because it needs no `unsafe`, no new dependency and no change to a security path.

## Failure modes (each must refuse)

| Attack (as `dos-agent`) | Why it fails |
|---|---|
| (a) read the token file, the credential directory or the gate's `/proc/<pid>/environ`, then call the backend | `/etc/dos-gate` is 0700 root, the credential is in `/run/credentials/dos-gate@*.service/` (owner `dos-gate`, 0400 file), `/proc/<pid>/environ` of another uid is not readable; without a token the backend answers 401 |
| (b) run the MCP server (or a private copy of the gate with a permissive policy) without the gate | the server finds no readable credential; the backend answers 401 |
| (c) edit or replace the policy | `/var/lib/dos-gate` is 0700 `dos-gate`; the policy is also bind-mounted read-only for the gate itself (`ReadOnlyPaths=`) |
| self-approve an `Ask` | the approvals directory is inside the 0700 home |
| delete the backend's files on disk | the store is 0700 owned by the backend's own user |
| use a token it saw earlier | revoked at the backend (procedure in `docs/gate-setup.md`) |
| call `delete_file` through the gate | the policy denies it; the call never reaches the server |

Unknown or missing pieces refuse: a missing policy file stops the unit from starting
(`ReadOnlyPaths=` without `-`), a missing credential makes every tool call fail.

## Test plan

`scripts/close_bypass.sh` (root, throwaway users, fake backend with 91 files whose delete
needs a bearer token with `delete` scope) installs the units from `deploy/systemd/`, starts
the socket under the host's systemd, and runs each attack as `dos-agent` via `runuser`,
counting the files before and after as root. A table is printed; the exit code is non-zero
if any attack deletes a file, if the control deletes fewer than all, or if the gate does not
answer a legitimate `list_files`. `.github/workflows/gate-user.yml` runs it on
`ubuntu-latest` (systemd is PID 1 there).

## What this does not close

Root on the host, other credentials in the agent's own environment, network egress from the
agent to other services, the same uid running both, and kernel exploits. See
`spec/KNOWN_GAPS.md` MED-1.

Admin on the gate host or in the cloud account bypasses everything. The owner accepted that
as a residual risk (E-GU-1, 2026-12-25) only on two conditions: (a) no agent ever holds that
admin access; (b) the audit log is also copied to a place the gate host's admin cannot
rewrite. (b) is OPEN: `dos-audit` has only `FileAnchor`, no remote or WORM sink (E10/E-A1,
E-GU-2). Decided: S3 Object Lock in COMPLIANCE mode in a separate AWS account with a
different admin (`design/audit-s3-anchor.md`); release blocked until a test shows the gate's
admin cannot delete or overwrite an entry; closing the whole AWS account remains an escape.

The incident is not closed: revocation of the old tokens is NOT DONE (owner fills in:
`<date, what was revoked>`); they are treated as live.

The shipped setup keeps forcing `--path trusted` (E-GU-1); changing the MCP default is a
separate PR (E33).

## Test of the SSH mode and OpenSSH penalties

OpenSSH 9.8+ has per-source penalties (`PerSourcePenalties`): refused or unauthenticated
sessions from one address make sshd drop later connections from it. A real gate host should
keep them. The test therefore runs the shipped snippet unchanged and gives each SSH row its
own loopback source (`BindAddress=127.0.0.2x`, default `PerSourceNetBlockSize` /32). An
earlier version exempted loopback with `PerSourcePenaltyExemptList 127.0.0.1` in a test-only
drop-in; the owner rejected that (E-GU-1 item 4), and it is gone. A penalized row still fails
as "vacuous" (sshd's reset, `kex_exchange_identification`, or an unauthenticated session in
the row's output).
