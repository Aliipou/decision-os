# Self-protection

The gateway guards its own state against the agent it governs. Theory: self-modification
may never weaken the verifier, and everything passes the verifier first. Design:
`design/safety.md`.

## What is protected

- The gateway home (default `~/.decision-os`): `policy.toml`, `learned.json`, `approvals/`,
  `keys/` (the audit signing key), `audit.jsonl` and its `.anchor`, `locks/`, install backups.
- Every explicit path the gateway was given (`proxy --policy`, `--audit`, `--key-file`).
- The client config files the installer wraps (`dos-install` `all_config_paths`: Claude
  Desktop, Claude Code, Cursor, Codex, ...). Project-local configs such as `.mcp.json` are
  not known to a running gateway and are not covered.

## The rule

`PolicyEngine::decide` runs the check before any policy rule, learned choice, approval or
observe mode, so none of them can lift it, and a policy file cannot delete it (it is not a
rule). A call is denied, and the denial is audited, when:

1. any string anywhere in its arguments, for every tool kind (reads included, because
   reading the key or the policy is an attack too), names a protected path after the engine's
   own normalisation: `..` and `.`, `~`, `$VAR` and `%VAR%`, `file://` URIs (percent
   decoded), case folding and `\` to `/` on Windows, relative paths resolved against the
   gateway's working directory, symlinks resolved when the target exists;
2. for shell-like tools (tool name with `run`, `exec`, `shell`, `bash`, `cmd`, ... or an
   argument named `command`, `script`, `args`, ...), the command text contains a protected
   path, the home directory name, or runs `decision-os approve|deny|approvals|policy|install|
   uninstall|keygen|ui|proxy|mcp-proxy`. This is best effort: shell text can be obfuscated
   (`$(printf ...)`, base64, variables set earlier).

Owner sovereignty is untouched: the owner uses the `decision-os` CLI and the dashboard
directly; the check only sees calls an agent makes through a governed MCP server.

## Home permissions

The gateway creates its home and subdirectories mode 0700 on Unix and refuses to start (exit
2) when the home or `policy.toml` is writable by group or others. On Windows the home lives
under the user profile, whose ACL is private to the user by default; the gateway does not
change ACLs.

## The honest limit

This is a check inside the gateway. A process outside it running as the same user (a shell the
agent obtained another way, a different tool that is not behind the gateway, the agent's own
code execution sandbox) can still edit these files. The real boundary is OS permissions:
run agents as a different user, or in a container or sandbox that cannot see the home, and
keep the policy and keys readable only by the owner. An external anchor for the audit log
(E-A1 in ESCALATION.md) closes the rollback case that file permissions cannot.
