# deploy/keyd (UNTESTED in this slice)

`dos-keyd.service` runs the trusted process as `dos-gate` with the hardening of
`task/gate-user` (`docs/gate-setup.md` on that branch: users, revocation, path ownership
checks all apply unchanged). The agent runs `dos-relay --unix /run/dos-keyd/keyd.sock` as its
MCP server command, as user `dos-agent`. The relay has no key and no token; keyd starts the
real MCP server itself with the credential from `LoadCredential`.

Peer authentication beyond the directory mode is ESCALATION E-KEYD-1. Windows is not a keyd
host (E-KEYD-2).
