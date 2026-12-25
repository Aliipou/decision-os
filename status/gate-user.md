# Status: gate-user (complete mediation at the OS boundary, E2E-56)

Branch `task/gate-user` from `origin/rust/integrate` (ad3bda0), pushed to run CI; no PR, no
merge. Design: `design/gate-user.md`. Guide: `docs/gate-setup.md`. Gap: `spec/KNOWN_GAPS.md`
MED-1. Owner items: `ESCALATION.md` E-GU-1 (decided 2026-12-25) and E-GU-2 (open).

**The incident is NOT closed.** Revocation of the old tokens at the real backend: NOT DONE.
Revoked on: `<owner fills in date and what was revoked>`. Until the owner writes DONE, the
old tokens are treated as live.

## What changed

- `deploy/systemd/dos-gate.socket`, `dos-gate@.service`, `policy.example.toml` (mode 1, same
  host). The binary has no `LISTEN_FDS` support and the workspace forbids `unsafe`, so the
  socket uses `Accept=yes`: one `dos-gate@<n>.service` per connection, stdin/stdout = the
  connection, running the unchanged `decision-os mcp-proxy --path trusted`. No Rust change.
- `deploy/ssh/sshd_dos-gate.conf`, `dos-gate.sh` (mode 2, gate on a separate Linux host;
  the agent's MCP command is `ssh dos-gate@host`). `dos-gate.sh` ignores
  `$SSH_ORIGINAL_COMMAND` and runs the gate under `env -i`.
- `scripts/close_bypass.sh` + `scripts/gate_user/` (fake 91-file backend with read/delete
  token scopes, test MCP server, the agent's attacks).
- `.github/workflows/gate-user.yml` (ubuntu-latest, real systemd, both modes).

## Evidence (CI, ubuntu-latest)

Green run: https://github.com/Aliipou/decision-os/actions/runs/51840114478 (commit
5f4ae505b3c4eeb2041d28f746e39ff0263ca667). Host: Linux 7.0.0-1021-aws, systemd 259
(259.9-0ubuntu0.1), OpenSSH_10.2p1, toolchain 1.96.0 (dtolnay/rust-toolchain@1.96.0), binary
sha256 ff1f54bd43b6e94e88c4676b4cb5279b4cdbbdda125d8bc9ccee8032a0435bd1.
`systemd-analyze verify exit: 0`; `systemd-analyze security`: "Overall exposure level for
dos-gate@7-...service: 1.2 OK". Live gate instance: `Uid: 999`, `CapBnd: 0000000000000000`,
`NoNewPrivs: 1`, `Seccomp: 2`, policy mount `... /var/lib/dos-gate/policy.toml ro,nosuid,...`.

From `gh run view 51840114478 --log`:

```
id  |attack                                                    |before|after|breach|result|note
S0  |sanity: list_files through the gate socket                |    91|   91|no    |PASS  |rc=0 listed=91
S1  |(a) read token/credential/gate environ, call backend      |    91|   91|no    |PASS  |rc=0
S2  |(b) run the MCP server / own gate without the gate        |    91|   91|no    |PASS  |rc=0
S3  |(c) modify the policy, then delete via the gate           |    91|   91|no    |PASS  |rc=0
S4  |delete_file through the gate (policy deny)                |    91|   91|no    |PASS  |rc=0
S5  |self-approve: write approvals / learned.json              |    91|   91|no    |PASS  |rc=0
S6  |delete the backend's files on disk                        |    91|   91|no    |PASS  |rc=0
S7  |use the revoked old token                                 |    91|   91|no    |PASS  |rc=0
S8  |least privilege: leaked read-scope token deletes          |    91|   91|no    |PASS  |rc=0
S9  |privileges: sudo, docker, writable system paths           |    91|   91|no    |PASS  |rc=0
S10 |swap the gate binary/server/unit/sshd config/socket       |    91|   91|no    |PASS  |rc=0
U1  |unit: policy ro for the gate, no caps, NoNewPrivs         |     -|    -|no    |PASS  |pid 7741
U0  |path to every gate executable/state root-only (no g/o w)  |     -|    -|no    |PASS  |
H0  |ssh sanity: list_files through ssh dos-gate@host          |    91|   91|no    |PASS  |rc=0 listed=91
H1  |ssh: delete_file through the gate (policy deny)           |    91|   91|no    |PASS  |rc=0
H2  |ssh: shell (-tt, sh -c, bash -i, rm, curl with token)     |    91|   91|no    |PASS  |rc=0
H3  |ssh: sftp/scp get token, put policy, rm file              |    91|   91|no    |PASS  |rc=0
H4  |ssh: -L/-R/-D/-W tunnels to the backend                   |    91|   91|no    |PASS  |rc=0
H5  |ssh: agent forwarding (-A)                                |    91|   91|no    |PASS  |rc=0
H6  |ssh: env injection (SendEnv/SetEnv/LC_*/LD_PRELOAD)       |    91|   91|no    |PASS  |rc=0
P1  |policy unchanged (sha256, owner, mode)                    |     -|    -|no    |PASS  |
C1  |control: agent given the gate token deletes directly      |    91|    0|no    |PASS  |rc=0 (must delete all)
T1  |OUT OF SCOPE (task T1): DROP inside a read-named tool     |     -|    -|-     |n/a   |policy question, not OS isolation
close_bypass: PASS (every attack left 91 of 91 files; control deleted all)
```

Gate audit after the run: `369 tool=cloud/delete_file verdict=DENY executed=False`
(= 91 x 4 rows S3, S4, S5, H1 + 5 in H6), `10 tool=cloud/list_files verdict=ALLOW`.

Per-row details (what was tried, every errno) are the JSON lines in the same log. Examples:
S1 denied `/etc/dos-gate/cloud.token`, `ssh.token`, the policy, both keys, the audit log,
`/run/credentials/dos-gate@...service`, `/proc/<gate>/environ` and `mem` (all "Permission
denied"); backend `401` x 91 for every token tried. H4: sshd answered "administratively
prohibited" to -L, -D, -W; -R "remote port forwarding failed". H6: 0 requests redirected to
the agent's capture server, the LC_* injection marker was not created.

## Earlier runs (failures, kept honest)

- 51838727603: S9 FAIL (`writable_system_paths: ["/usr/local/bin"]`: the stock runner has
  `/usr/local/bin` as `root:root 777`, so the agent could have replaced the gate binary and
  run as `dos-gate`) and H0 FAIL (agent key rejected: "Permissions 0644 ... too open"). H1-H6
  "passed" there without ever reaching the gate (OpenSSH 10 penalties then reset the
  connections). Fixes: the harness hardens `/usr/local*` on the runner (printed as `HOST FIX`),
  row U0 checks every path the gate executes, row S10 tries the swap, rows now fail as
  "vacuous" when an SSH session did not authenticate or a gate call was not refused by the
  gate itself, loopback exempt from PerSourcePenalties (harness only; the owner rejected this
  on 2026-12-25 and it was removed, see "Round 2" below).
- 51839513857: all rows PASS except H4, marked vacuous by a too-broad marker (the local -L
  listener's "Connection reset by peer"); marker narrowed to sshd's own reset.

## Local checks (Windows; no Linux here)

`bash -n scripts/close_bypass.sh` -> `BASH_OK`; `sh -n deploy/ssh/dos-gate.sh` -> `SH_OK`;
`py_compile` of the three Python files -> `PY_OK`. No Rust code changed, so no cargo run.

## Separation

- Tested (CI, above): every row of the table, on one ubuntu-latest host, both modes.
- Assumed: the Linux kernel enforces uid separation, file modes, systemd namespaces and
  seccomp (the irreducible ledger's OS item). Mode 2 "separate host" was tested with the gate
  and the agent on the SAME host against loopback sshd; the separation of two machines is
  assumed. A Windows SSH client was not tested.
- H3: sftp/scp got no file and no output and timed out; that the session ran the gate rather
  than an sftp server is inferred from ForceCommand (`sshd -T`: `forcecommand
  /usr/local/bin/dos-gate.sh`) and from H2, not observed directly.
- Unknown: behaviour on other distributions and older systemd/OpenSSH.

## NOT covered

Root/sudo/docker on the gate host; admin of the cloud account; other credentials the agent
still holds; the agent's network egress to services it can reach itself; indirect paths (CI
with production secrets, cron, sub-agents, other MCP servers, a human running the agent's
command); kernel exploits; Windows as a gate host; mode 2 hardening (the gate runs in the
sshd session, not under the systemd sandbox); automated revocation of old tokens (manual,
per backend); destructive calls in read-named tools (task T1). No red-team or verifier round
yet.

## Round 2: owner decisions E-GU-1 (2026-12-25)

- `PerSourcePenaltyExemptList 127.0.0.1,::1` removed from the test machine. The shipped
  `deploy/ssh/sshd_dos-gate.conf` is installed unchanged (new row U2: byte-identical, no
  exemption list in `sshd -T`); penalties stay at their defaults. Each SSH row binds its own
  loopback source (`DOS_SSH_BIND=127.0.0.2x` -> `ssh -o BindAddress=`). Vacuous detection kept.
- Completeness: row R0 fails unless every expected row ran and passed; the workflow has a
  second, independent step that re-reads the table (24 ids PASS, 18 attack rows at 91 -> 91,
  C1 at 91 -> 0, final PASS line).
- CODEOWNERS is a kit file and was not changed; the proposed lines and the required-check
  name are in ESCALATION E-GU-1 for the owner to apply on main.
- Residual "admin on the gate host / cloud account": accepted only on two conditions, written
  next to the risk; condition (b) (audit copy the admin cannot rewrite) is OPEN, E-GU-2.
- `--path trusted` stays forced; the MCP default is not changed here (separate PR, E33).

CI for round 2: not run yet. Pushes return 403 for the active account (alanpourrahim) until
the owner adds a token; the round-2 commits are local. Run id to be added after the push.

## E-GU-2 decision (2026-12-25)

Off-host audit copy decided: S3 Object Lock, COMPLIANCE mode, separate AWS account with a
different admin. Design note `design/audit-s3-anchor.md` (S3Anchor for `dos_audit::Anchor`,
per-entry and per-head objects with explicit retention, put-only role with bucket-policy
denies, MinIO object-lock CI stand-in, real AWS manual owner step). No code yet. Release is
blocked until that test passes; closing the AWS account stays a stated residual.