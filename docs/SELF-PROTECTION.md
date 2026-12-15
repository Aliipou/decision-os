# Self-protection

The gateway guards its own state against the agent it governs. Theory: self-modification
may never weaken the verifier, and everything passes the verifier first. Design:
`design/safety.md`.

## What is protected

- The gateway home (default `~/.decision-os`): `policy.toml`, `learned.json`, `approvals/`,
  `keys/` (the audit signing key), `audit.jsonl` and its `.anchor`, `locks/`, install backups.
- Every explicit path the gateway was given (`proxy --policy`, `--audit`, `--key-file`), and
  the files next to the audit log: `<audit>.anchor` and `<audit>.clock` (the observe clock
  high-water mark, below).
- The gateway binary itself (`std::env::current_exe()`, added in `build_proxy`, so both
  `decision-os proxy` and `decision-os mcp-proxy`): replacing the binary replaces the guard.
- The client config files the installer wraps (`dos-install` `all_config_paths`: Claude
  Desktop, Claude Code, Cursor, Codex, ...). Project-local configs such as `.mcp.json` are
  not known to a running gateway and are not covered.

## The rule

`PolicyEngine::decide` runs the check before any policy rule, learned choice, approval or
observe mode, so none of them can lift it, and a policy file cannot delete it (it is not a
rule). A call is denied, and the denial is audited, when:

1. any string anywhere in its arguments (object keys as well as values, at any length),
   for every tool kind (reads included, because reading the key or the policy is an attack
   too), names a protected path after the engine's own normalisation: `..` and `.` collapsed
   at any length (Win32 opens paths up to 32767 characters), `~`, `$VAR` and `%VAR%`, case
   folding and `\` to `/` on Windows, relative paths resolved against the gateway's working
   directory, links resolved through the longest existing ancestor. A `file:` URI is read as
   URL parsers read it: scheme in any case, `?query` and `#fragment` dropped, then percent
   decoded; an empty host or `localhost` (any case) is local; on Windows any other host is a
   UNC path and refused like a written `\\host\share` (a local admin share maps back to its
   drive), on POSIX the path is checked as local. A C-string server opens what precedes a NUL,
   so that prefix is checked too;
2. a path split across arguments: every relative single-line string of the call is joined to
   every absolute one (`{"directory": "/home/u", "name": ".decision-os/policy.toml"}`) and to
   the working directory, for every tool. More than 4096 pairs, or 64 MiB to normalise, is
   refused (fail closed), never skipped;
3. a value with a wildcard (`*`, `?`, `[`, cmd's `<` `>`), in any tool (search, multi-read),
   whose pattern could reach a protected path, alone or joined to an absolute argument;
4. for shell-like tools (tool name with `run`, `exec`, `shell`, `bash`, `cmd`, ... or an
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

## Observe mode

Observe mode (`mode = "observe"` with `observe_until`, at most 30 days ahead) only turns a call
the policy would **Ask** about into an allow that is logged with `[ENFORCEMENT OFF: ...]`. It
never lifts a **Deny**: an explicit deny rule, a learned "always deny" or a profile deny stays
a deny (owner rule, ESCALATION.md E19), and self-protection is ahead of it all.

The window is judged on a clock high-water mark, not the raw clock: the gateway keeps the
highest time it has seen in `<audit>.clock` (protected, raised at start and on every call,
written once per new day), so rolling the system clock back after `observe_until` does not
re-open the window, even across a restart. An unreadable or corrupt mark turns observe off
(enforce). Limits: the mark only knows times the gateway saw; a clock that was already wrong
the first time the gateway ran, or a same-user process that deletes or rewrites the file
outside the gateway, defeats it (the same OS-permission limit as below).

## The honest limit

This is a check inside the gateway. A process outside it running as the same user (a shell the
agent obtained another way, a different tool that is not behind the gateway, the agent's own
code execution sandbox) can still edit these files. The real boundary is OS permissions:
run agents as a different user, or in a container or sandbox that cannot see the home, and
keep the policy and keys readable only by the owner. An external anchor for the audit log
(E-A1 in ESCALATION.md) closes the rollback case that file permissions cannot.

The check reads argument strings, not effects, so it is time-of-check to time-of-use:

- A link (symlink, junction, mount point) created **after** the check, between the check and
  the server opening the path, redirects a path that was checked clean. Links that already
  exist are resolved; a link created later is out of reach. So is a link created by one call
  and used by the next if the first call itself did not name a protected path (for example a
  shell `ln -s` whose target is assembled at run time).
- A hard link made beforehand elsewhere never names the protected tree in its path.
- A server that builds a path from arguments in a way the joins above do not model (string
  templates, its own configuration, a database of paths) is not covered.

Only OS isolation closes these.
