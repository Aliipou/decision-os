# Installing the gate so the agent cannot go around it (Linux)

A gate that runs as the same user as the agent cannot stop the agent. In an earlier test the
agent read the cloud token itself, called the backend directly and deleted all 91 test
files. The gate's log showed only a DENY, because the gate never saw the call that did the
damage. Policy cannot fix that. The fix is to take the credential away from the agent: the
gate runs as its own user, holds the token, and the agent only gets a way to talk to it.

This guide covers Linux gate hosts. **Windows is not covered as a gate host** (no tested
same-host isolation). A Windows (or macOS) agent can still use mode 2: the gate runs on a
separate Linux host and the agent reaches it over SSH. Mode 2 was tested with a Linux SSH
client only.

Two modes:

| | Mode 1: same host, systemd | Mode 2: separate host, SSH |
|---|---|---|
| Gate runs as | `dos-gate`, started per connection by `dos-gate.socket` | `dos-gate`, as the sshd `ForceCommand` |
| Agent gets | the unix socket `/run/dos-gate/gate.sock` (group `dos-agent`, 0660) | an SSH key that can only start the gate |
| Agent's MCP command | `socat - UNIX-CONNECT:/run/dos-gate/gate.sock` (or any client that speaks MCP over a unix socket) | `ssh dos-gate@gate-host` |
| Token reaches the gate as | a systemd credential (`LoadCredential=`), root-only at rest | `/etc/dos-gate/ssh.token`, owner `dos-gate`, 0400 |
| Files | `deploy/systemd/` | `deploy/ssh/` |

Both run the same binary on the trusted path:
`decision-os mcp-proxy --home /var/lib/dos-gate --client <id> --server <name> --path trusted -- <MCP server>`.

## Requirements for the agent's user (both modes)

- Its own user (`dos-agent` below), never the gate's user and never root.
- No `sudo`, not in the `docker`, `lxd`, `adm`, `wheel` or `sudo` groups, not in group
  `dos-gate`. Any of these gives it the gate's files (`docker run -v /:/host` is root).
- It must not be able to change anything the gate executes or reads. Every file the gate
  runs (the binary, the MCP server, `dos-gate.sh`, the interpreter) and every directory above
  it must be root-owned and not group- or world-writable. Check this; do not assume it. The
  stock GitHub `ubuntu-latest` runner ships `/usr/local/bin` as `root:root 777`, so any user
  can replace a binary there and run as `dos-gate` at the next connection
  (`scripts/close_bypass.sh` fixes it on the runner, row U0 checks the whole path, row S10
  tries the swap):

  ```sh
  for p in /usr/local/bin/decision-os /usr/local/lib/dos-gate/mcp-server; do
    q=$(readlink -f "$p"); while [ "$q" != / ]; do stat -c '%U %a %n' "$q"; q=$(dirname "$q"); done
  done   # every line: owner root, and the group and other digits without write (755, 644: yes; 775, 777: no)
  ```
- No other copy of the credential: remove it from the agent's environment, `.env` files,
  shell history, `~/.aws`, `~/.config/gcloud`, CLI logins, browser sessions, CI secrets it
  can read, and other MCP servers it runs directly. Then revoke (next section).

## Revoke every token the agent has seen

Moving the token does not help if the agent already has a copy. At the backend (cloud
console, database, API provider):

1. Issue a new token for the gate only, with the smallest scope that covers the tools the
   policy allows (read-only if the gate only reads; no admin, no IAM rights). If the backend
   can restrict a token to a source address, restrict it to the gate host.
2. Put the new token in place (below) and check that the gate works.
3. Revoke every older token, key and session the agent or its machine ever held. List them
   at the backend; do not rely on memory.

This cannot be automated generically: every backend has its own revocation interface.

**Status for the earlier incident (the real cloud account): NOT DONE.** Revoked on:
`<owner fills in date and what was revoked>`. Until the owner writes DONE here, treat the old
tokens as live: the incident is not closed, and the isolation below does not help against
whoever holds a copy.
`scripts/close_bypass.sh` checks the result for its fake backend (row S7: the revoked old
token gets 401) and that a read-scope token cannot delete (row S8: 403).

## Mode 1: same host, systemd socket activation

### Why `Accept=yes`

The binary has no `LISTEN_FDS` support (taking an inherited fd needs `unsafe`, which the
workspace forbids), and `mcp-proxy` serves one session over its own stdin and stdout. So the
socket uses inetd-style activation: systemd accepts each connection and starts one
`dos-gate@<n>.service` with the connection as stdin and stdout. No code change was needed.
Instances share `/var/lib/dos-gate`; the audit lock and the sqlite spent store serialize them.

### Install (as root)

```sh
# users
useradd --system --home-dir /var/lib/dos-gate --no-create-home --shell /usr/sbin/nologin dos-gate
useradd --create-home --shell /bin/bash dos-agent        # or use the agent's existing user
# binary and the real MCP server the gate should front
install -o root -g root -m 0755 target/release/decision-os /usr/local/bin/decision-os
install -d -o root -g root -m 0755 /usr/local/lib/dos-gate
install -o root -g root -m 0755 <your MCP server or a wrapper script> /usr/local/lib/dos-gate/mcp-server
# token: root-only at rest; systemd hands it to the gate as $CREDENTIALS_DIRECTORY/cloud-token
install -d -o root -g dos-gate -m 0750 /etc/dos-gate
( umask 077; printf '%s\n' "$NEW_TOKEN" > /etc/dos-gate/cloud.token )
# state: policy, audit log, keys, spent store, approvals. 0700, policy 0400
install -d -o dos-gate -g dos-gate -m 0700 /var/lib/dos-gate
install -o dos-gate -g dos-gate -m 0400 deploy/systemd/policy.example.toml /var/lib/dos-gate/policy.toml
# units
install -o root -g root -m 0644 deploy/systemd/dos-gate.socket deploy/systemd/dos-gate@.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/dos-gate.socket /etc/systemd/system/dos-gate@.service
systemctl daemon-reload
systemctl enable --now dos-gate.socket
```

The MCP server reads its token from `$CREDENTIALS_DIRECTORY/cloud-token`. A server that wants
an environment variable needs a wrapper that reads the file and execs it (keep the token out
of argv: `/proc/<pid>/cmdline` is world-readable).

Adapt `ExecStart` (client id, server name, server path) with a drop-in
(`systemctl edit dos-gate@.service`), not by editing the shipped file.

### What the unit enforces

`User=dos-gate`, `NoNewPrivileges`, an empty `CapabilityBoundingSet`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectProc=invisible`, kernel and cgroup
protection, `RestrictNamespaces`, `MemoryDenyWriteExecute`, a `@system-service` syscall
filter, `UMask=0077`. Writable: only `/var/lib/dos-gate`; inside it the policy is mounted
read-only even for the gate, and a missing policy stops the unit from starting.

Adjust per host:

- `MemoryDenyWriteExecute=yes` breaks MCP servers that JIT-compile (Node.js, the JVM):
  remove it in a drop-in for those.
- The MCP server needs network access to its backend. Narrow it with
  `IPAddressDeny=any` and `IPAddressAllow=<backend>`.

### Check

```sh
ls -l /run/dos-gate/gate.sock          # srw-rw---- dos-gate dos-agent
sudo -u dos-agent cat /etc/dos-gate/cloud.token      # Permission denied
systemd-analyze security dos-gate@x.service
```

## Mode 2: gate on a separate Linux host, over SSH

Use this when the agent runs on Windows or macOS, or when you do not trust the agent's host
at all. The gate host holds the token; the agent host holds only an SSH key that can start
the gate and nothing else.

### On the gate host (as root)

```sh
useradd --system --home-dir /var/lib/dos-gate --no-create-home --shell /bin/sh dos-gate
usermod -p '*' dos-gate       # no password; sshd needs a real shell to run ForceCommand
install -o root -g root -m 0755 target/release/decision-os /usr/local/bin/decision-os
install -d -o root -g root -m 0755 /usr/local/lib/dos-gate
install -o root -g root -m 0755 <your MCP server or wrapper> /usr/local/lib/dos-gate/mcp-server
install -o root -g root -m 0755 deploy/ssh/dos-gate.sh /usr/local/bin/dos-gate.sh
install -d -o root -g dos-gate -m 0750 /etc/dos-gate
( umask 077; printf '%s\n' "$NEW_TOKEN" > /etc/dos-gate/ssh.token ); chown dos-gate:dos-gate /etc/dos-gate/ssh.token; chmod 0400 /etc/dos-gate/ssh.token
install -d -o dos-gate -g dos-gate -m 0700 /var/lib/dos-gate
install -o dos-gate -g dos-gate -m 0400 deploy/systemd/policy.example.toml /var/lib/dos-gate/policy.toml
# the agent's public key, root-owned, restricted a second time
printf 'restrict,command="/usr/local/bin/dos-gate.sh" %s\n' "$(cat agent_key.pub)" > /etc/dos-gate/authorized_keys
chmod 0644 /etc/dos-gate/authorized_keys
# sshd
install -o root -g root -m 0644 deploy/ssh/sshd_dos-gate.conf /etc/ssh/sshd_config.d/50-dos-gate.conf
sshd -t && systemctl restart ssh
sshd -T -C user=dos-gate,host=agent,addr=<agent ip> | grep -Ei 'forcecommand|forwarding|permittty'
```

`deploy/ssh/sshd_dos-gate.conf` is the owner's snippet plus explicit forwarding, tunnel and
authentication lines:

```
Match User dos-gate
    AuthorizedKeysFile /etc/dos-gate/authorized_keys
    AuthenticationMethods publickey
    ForceCommand /usr/local/bin/dos-gate.sh
    DisableForwarding yes
    AllowTcpForwarding no
    AllowAgentForwarding no
    AllowStreamLocalForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitTTY no
    PermitUserRC no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
```

If your `sshd_config` does not include `sshd_config.d` at the top, put the block at the end
of `sshd_config` instead (a `Match` block runs to the end of the file).

`dos-gate.sh` ignores `$SSH_ORIGINAL_COMMAND`, clears the environment with `env -i` (so
`SendEnv`/`SetEnv`/`LC_*` from the client never reach the gate or the MCP server) and passes
the token's path, not its value. The authorized key is root-owned, outside the gate's
writable home, so even the gate process cannot add keys.

### On the agent host

```sh
ssh-keygen -t ed25519 -f ~/.ssh/dos_gate     # give the .pub to the gate host's admin
ssh-keyscan gate-host >> ~/.ssh/known_hosts  # verify the fingerprint out of band
```

The MCP client's server command becomes `ssh -i ~/.ssh/dos_gate -o BatchMode=yes
dos-gate@gate-host`. Windows: the built-in OpenSSH client works the same way, but this
was not tested.

### Mode 2 limits

- In mode 2 the gate runs in the sshd session, not under the systemd hardening of mode 1.
  The boundary is the user `dos-gate` and the separate host.
- Restrict the backend token to the gate host's address where the backend allows it, and
  firewall the backend so the agent host cannot reach it at all; then a stolen token from
  elsewhere is useless too.
- The SSH key is a credential for the gate, not for the backend: losing it lets someone use
  the gate under its policy, never bypass it. Rotate it like any key.

## What this does not protect against

- **Admin on the gate host or in the cloud account bypasses everything.** Root (or sudo, or
  the docker group) on the gate host reads the token, the keys and the policy. An admin of
  the cloud account can issue new tokens. The owner accepted this as a residual risk
  (2026-12-25, E-GU-1) **on two conditions, both required:**
  1. No agent ever holds admin on the gate host or in the cloud account (not directly, not
     through a host, CI job, sub-agent or credential it can reach).
  2. The audit log is also copied to a place the gate host's admin cannot rewrite (an
     append-only remote or WORM sink), so an admin's bypass is still visible. **OPEN:**
     `dos-audit` has only a file anchor and no remote sink today, so the gate unit has
     nothing to enable yet (E10/E-A1: production must not rely on a file-only anchor).
     Decided (E-GU-2): AWS S3 Object Lock in COMPLIANCE mode (not governance) in a separate
     AWS account with a different admin; design in `design/audit-s3-anchor.md`. **Release is
     blocked** until a test shows the gate's admin cannot delete, overwrite or shorten the
     retention of an entry. Residual even then: closing the whole AWS account that holds the
     bucket is still an escape. Until the sink exists, condition 2 is not met and this risk
     is not covered.
- Other credentials the agent still holds (environment, files, CI secrets, browser
  sessions): the gate only protects the credential it holds. Revoke the rest.
- Network egress: the agent can still reach any service it has its own access to. Block the
  backend from the agent's host where you can.
- Indirect paths: the agent pushing code that CI deploys with production secrets, cron jobs,
  sub-agents or other MCP servers that hold their own tokens, or a human who runs a command
  the agent suggested.
- A destructive call hidden in a tool the policy treats as a read (`DROP` inside
  `query_database`): that is the gate's classification (task T1), not OS isolation.
- Kernel exploits and same-host side channels (mode 2 removes the same-host part).

## Proving it on your host

`scripts/close_bypass.sh` (root, disposable host only; it creates throwaway users and
refuses to run if `dos-gate`, `dos-agent` or an existing install is present) runs both modes
against a fake backend with 91 files and prints one row per attack. CI runs it on
`ubuntu-latest` in `.github/workflows/gate-user.yml`, which fails when any expected row is
missing or not PASS (row R0 and a second check in the workflow), so a run with zero attacks
cannot pass, and when the control (the agent holding the token) does not delete all 91.

The SSH rows use the shipped `sshd_dos-gate.conf` unchanged, with OpenSSH's per-source
penalties (`PerSourcePenalties`, OpenSSH 9.8+) left on as a real host should keep them. Each
SSH row connects from its own loopback source address (`BindAddress=127.0.0.2x`; the default
`PerSourceNetBlockSize` is /32), and a row whose sessions were refused or penalized fails as
"vacuous" instead of passing.

```sh
cargo build --release -p dos-cli
sudo scripts/close_bypass.sh --bin target/release/decision-os --mode both
```
