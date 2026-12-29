#!/bin/sh
# Decision OS gate, SSH mode: the ForceCommand of user dos-gate on the gate host
# (deploy/ssh/sshd_dos-gate.conf). Every SSH session of dos-gate runs this and nothing else.
#
# - $SSH_ORIGINAL_COMMAND (what the client asked to run) is ignored on purpose.
# - env -i drops every variable the client sent (SendEnv/SetEnv, LANG, LC_*) before the gate
#   and the MCP server start; only the fixed values below reach them.
# - The upstream token stays in /etc/dos-gate/ssh.token (owner dos-gate, 0400, directory
#   root:dos-gate 0750). Its path, not its value, is passed, so it never appears in argv.
# - The gate starts the MCP server from an empty environment plus its allow-list (D-06);
#   --pass-env DOS_CLOUD_TOKEN_FILE hands the token path on by name.
# Install guide: docs/gate-setup.md (Linux gate host; the agent may run anywhere).
set -eu
umask 077
exec /usr/bin/env -i \
    PATH=/usr/local/bin:/usr/bin:/bin \
    HOME=/var/lib/dos-gate \
    LANG=C.UTF-8 \
    DOS_CLOUD_TOKEN_FILE=/etc/dos-gate/ssh.token \
    /usr/local/bin/decision-os mcp-proxy --home /var/lib/dos-gate --client agent-ssh \
    --server cloud --path trusted --pass-env DOS_CLOUD_TOKEN_FILE \
    -- /usr/local/lib/dos-gate/mcp-server
