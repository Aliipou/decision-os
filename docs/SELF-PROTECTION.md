# Self-protection

The gateway guards its own state against the agent it governs. Theory: self-modification
may never weaken the verifier, and everything passes the verifier first. Design:
`design/safety.md`.

## What is protected

- The gateway home (default `~/.decision-os`): `policy.toml`, `learned.json`, `approvals/`,
  `keys/` (the audit signing key), `audit.jsonl` and its `.anchor`, `locks/`, install backups.
- Every explicit path the gateway was given (`proxy --policy`, `--audit`, `--key-file`), and
  the files next to the audit log: `<audit>.anchor` and `<audit>.clock` (the observe clock
  high-water mark, below) and `<audit>.clock.tmp`, the file it is written through.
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
   URL parsers read it: scheme in any case, `\` read as `/`, `?query` and `#fragment`
   dropped, then percent decoded (an overlong UTF-8 form such as `%C0%AF` is read as the ASCII
   character), then cut at a NUL (`%00`); `C|` is `C:`; an empty host or `localhost` (any
   case) is local; on Windows any other host is a UNC path and refused like a written
   `\\host\share` (a local admin share maps back to its drive), on POSIX the path is checked
   as local. A C-string server opens what precedes a NUL, so that prefix is checked too. On
   POSIX repeated leading slashes collapse (`//x` and `///x` are `/x`; exactly `//` is read as
   the root). On Windows a single line starting with exactly `//` is a UNC path only when it
   parses as `//host/share/...` (valid host, a share, something after it, no spaces) or is a
   `//./` or `//?/` device path; otherwise it is text (`// TODO`, `//cdn.example.com/x.js`).
   Every value is also checked in its Windows best-fit reading (fullwidth `／` `＼` `．` and the
   other fullwidth ASCII forms, `∕`, `∖`, `⁄`, the yen and won signs): a server that opens
   files through an ANSI (`...A`) API sees separators and dots there;
2. a path split across arguments, for every tool. Every path-like relative string is joined
   to every absolute one (`{"directory": "/home/u", "name": ".decision-os/policy.toml"}`).
   Path-like means no line break, segments of at most 255 characters, and no whitespace
   unless the text has a `..` segment, a component of a protected root (a user name with a
   space) or a protected name; content such as `let a = 1;` is not joined. Pairs are checked
   in full, links resolved, up to 16 384, and lexically up to 2^20. Chains over three to five
   arguments (an absolute value, then up to four relative segments in any order, since JSON
   object order is not reliable) are followed lexically and pruned as soon as the path cannot
   lead into a protected root. Only a pathological call (over 2^20 pairs, 64 MiB to join, or
   200 000 chain steps) is refused for its size;
3. a value with a wildcard (`*`, `?`, `[`, cmd's `<` `>`), in any tool (search, multi-read),
   whose pattern could reach a protected path, alone or joined to an absolute argument. A
   relative pattern is resolved against the call's directory arguments (`path`, `dir`, `cwd`,
   `root`, ...) when it has any, else the working directory. A brace group in a pattern or a
   path-like value (`.{decision-os,x}`, `.decision-{os,zz}`, `{a..e}`) is expanded, at most
   256 names; a larger one is checked with every group read as `*`;
4. for shell-like tools (tool name with `run`, `exec`, `shell`, `bash`, `cmd`, ... or an
   argument named `command`, `script`, `args`, ...), the command text contains a protected
   path, the home directory name, or runs `decision-os approve|deny|approvals|policy|install|
   uninstall|keygen|ui|proxy|mcp-proxy`. The text is also read as a shell reads it: quotes and
   escapes removed in the POSIX `sh` reading (single and double quotes, backslash, `$'\x2e'`)
   and in the `cmd` reading (`^`, `"`), braces expanded, and each word checked as above. This
   is still best effort: shell text can be obfuscated (`$(printf ...)`, base64, variables set
   earlier).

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
(enforce). So does a mark that cannot be saved: until a save succeeds, every verdict's reason,
and so every audit entry, ends with `[observe clock ... not saved: ...]`. Limits: the mark
only knows times the gateway saw; a clock that was already wrong the first time the gateway
ran, or a same-user process that deletes or rewrites the file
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
  templates, its own configuration, a database of paths, more than five arguments) is not
  covered. Chains of three or more arguments are followed lexically from the absolute value
  and its link-resolved form; a link inside a later segment is resolved only for pairs.
- Above 16 384 directory/name pairs (up to the 2^20 refusal bound) the pairs are compared
  lexically, without resolving links.
- Lookalikes are read the way a best-fit conversion maps them; a code page with other
  mappings, or a server that normalises Unicode itself (NFKC folds `／` to `/` too, which the
  fullwidth rule covers), could read other characters as separators.

Only OS isolation closes these.
