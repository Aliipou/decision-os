# deploy/keyd (UNTESTED in this slice)

Three processes, three users (decision D-05, `design/keyd-split.md` section 3):

| Unit | User | Holds |
|---|---|---|
| `dos-keyd.service` | `dos-gate` | decision key, keyd audit key, spent store, tool manifest |
| `dos-executor.service` | `dos-exec` (group `dos-agent`) | upstream pipes and credential (`LoadCredential`), its own audit key, keyd's public key |
| relay (the agent's MCP server command) | `dos-agent` | nothing |

The agent's MCP server command is
`dos-relay --keyd-unix /run/dos-keyd/keyd.sock --exec-unix /run/dos-executor/exec.sock`.
Both units carry the hardening of `task/gate-user` (`deploy/systemd/dos-gate@.service`,
`docs/gate-setup.md`: users, revocation, path ownership checks apply unchanged). After keyd's
first start, the owner copies `/var/lib/dos-keyd/kernel.pub` to `/etc/dos-executor/keyd.pub`
(pinning) and writes `/etc/dos-keyd/tools.json` (`{"tools":[...]}`, the server's tools as the
owner approves them).

Peer authentication beyond the directory mode is ESCALATION E-KEYD-1 (until then, any process
in group `dos-agent` can send SPEND to keyd and burn a permit whose token id it knows; it cannot
cause an effect). Windows is not a keyd host (E-KEYD-2).
