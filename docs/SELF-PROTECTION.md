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
   the root). On Windows a single line starting with exactly `//` is a UNC path when its first
   two segments are a valid host and a share with no whitespace and something follows them
   (whitespace later in the path does not matter), or when it is a `//./` or `//?/` device
   path; otherwise it is text (`// TODO`, `//cdn.example.com/x.js`).
   Every value is also checked in its Windows best-fit reading (fullwidth `／` `＼` `．` and the
   other fullwidth ASCII forms, `∕`, `∖`, `⁄`, the yen and won signs): a server that opens
   files through an ANSI (`...A`) API sees separators and dots there;
2. a path split across arguments, for every tool. Every path-like relative string is joined
   to every absolute one (`{"directory": "/home/u", "name": ".decision-os/policy.toml"}`).
   Path-like means no line break, segments of at most 255 characters, and no whitespace
   unless the text has a `..` segment, a component of a protected root (a user name with a
   space) or a protected name; content such as `let a = 1;` is not joined. A relative name's
   brace groups are expanded (a name whose expansion cannot be completed within the limits is
   refused) and a name with a wildcard is checked as a pattern. Pairs are
   checked in full, links resolved, up to 16 384, and lexically beyond. A relative value with
   whitespace that is not path-like is still followed through the file system, segment by
   segment, and resolved when a segment that exists is a link (a junction named `my alias`).
   Chains over three to five arguments (an absolute value, then up to four relative segments
   in any order, since JSON object order is not reliable) are followed lexically and pruned as
   soon as the path cannot lead into a protected root. A pathological call (over 2^20 pairs,
   64 MiB to join, or 200 000 chain steps) is refused for its size;
3. a value with a wildcard (`*`, `?`, `[`, cmd's `<` `>`), in any tool (search, multi-read),
   whose pattern could reach a protected path, alone or joined to an absolute argument. A
   relative pattern is resolved against every directory argument of the call (`path`, `dir`,
   `cwd`, `root`, ...) and against the working directory, since a `path` may be an output file
   rather than the search root. A search pattern (`pattern`, `regex`, `query`, `search`,
   `grep`, `text`) next to directory arguments is resolved against the directory arguments
   only, not the working directory, when every directory argument is an existing directory (a
   regular expression `.*` beside `"path": "src"` is not a glob of cwd). When any directory
   argument is a regular file, does not exist, has a wildcard or cannot be made absolute, the
   pattern is resolved against the working directory as well. A directory argument that is a
   link (symlink, junction) is compared both as written and at its physical path; when an
   existing path cannot be resolved, the working directory is compared too. A value with line
   breaks (a list of paths or globs, one per line; `\n`, `\r\n`, NEL, U+2028, U+2029) is
   checked line by line, every line as a path and as a pattern (links are resolved for the
   first 256 lines; later lines are compared lexically, and a relative one only when the
   working directory, popped once per `..`, is inside or above a root). A brace group is expanded
   in a wildcard pattern, a path-like value, a value with a separator, and any value under an
   argument name that holds
   paths or patterns (`path`, `files`, `include`, `glob`, `pattern`, ... or a name containing
   `path`, `file`, `dir`, `glob`, ...); a relative expansion is resolved against the directory
   arguments and, under the rule above, the working directory (`{.decision-os,zz}/policy.toml`).
   Expansion follows bash: `.{decision-os,x}`, `.decision-{os,zz}`, `{a..e}`, `{01..10}` with
   zero padding, a zero step read as 1 (`{o..o..0}` is `o`), and `\{` `\}` `\,` read as
   literals (a value with a backslash is also expanded with the backslash ignored, since on
   Windows it is a separator). A body shaped like a sequence that bash leaves literal
   (`{state..state..0}`) is also read as each of its end points, in case a laxer expander takes
   them. At most 256 names and 4096 steps are produced, counted before duplicates are dropped.
   A word or value whose expansion cannot be completed within those limits, the nesting limit
   or the work budget, or that has an out-of-range sequence (`{a,a}{a,a}...`, `x{1..300}`,
   `{1..99999999999999999999}`), is denied ("brace expansion too large to check"). It is not
   approximated: a group's alternatives may span several path components
   (`/home/{ali/.decision-os,zz}/x{1..300}`), which no one-component wildcard reading covers.
   The one exception is plain text under an argument name that does not hold paths or
   patterns (file content). It is still checked as written, but its overflow is not refused
   when no expansion could reach a root: it has no `/`, `\`, `~`, `$`, `%`, `..` or drive
   (`C:`, `}:`), and no component of any root (or protected dot-name) appears in it as a
   subsequence of its characters, which is what a single relative name formed by an expansion
   would need. Anything else stays denied. This can deny a benign command such as
   `echo {1..1000}`; that is the fail-closed direction;
4. for shell-like tools (tool name with `run`, `exec`, `shell`, `bash`, `cmd`, ... or an
   argument named `command`, `script`, `args`, ...), the command text contains a protected
   path, the home directory name, or runs `decision-os approve|deny|approvals|policy|install|
   uninstall|keygen|ui|proxy|mcp-proxy`. The text is also read as a shell reads it: quotes and
   escapes removed in the POSIX `sh` reading (single and double quotes, backslash, `$'\x2e'`)
   and in the `cmd` reading (`^`, `"`), braces expanded (a word too large to expand is
   denied, as in 3), and each word checked as above. As in bash, braces are also expanded on
   the raw word before quote removal, where a quoted or escaped `{` `}` `,` is literal
   (`/srv/{state,\}x}` is `/srv/state` and `/srv/}x`); each result then has its quotes
   removed. This
   is still best effort: shell text can be obfuscated (`$(printf ...)`, base64, variables set
   earlier).

The whole check runs on a per-call budget: 4 000 000 work steps (normalising, brace-expansion
nodes, glob comparisons, file-system lookups, chain steps) and 2 seconds. A call whose
arguments cannot be checked within it is denied ("could not be checked within the
self-protection work budget"), never allowed. On a heavily loaded machine the time bound can
deny a large but benign call; that is the fail-closed direction.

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
(enforce), and so does a mark that cannot be saved. Either way every verdict's reason, and so
every audit entry, ends with `[observe clock ... unreadable, observe mode off]` or
`[observe clock ... not saved: ...]` (a failed save is retried on the next call). Two proxies
share `<audit>.clock.tmp`; if their saves collide, one save fails and is retried, observe
staying off meanwhile. A mark far in the future (a clock that once ran ahead) keeps observe
off until the real clock passes it; the owner removes the file to reset it. Limits: the mark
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

## What this is not

Self-protection matches argument strings. It is defence in depth, not a boundary, and it
cannot become a complete one: tools and shells interpret strings (quoting, escapes, brace and
glob expansion, variables, encodings, links, their own path joins) in ways a matcher outside
them cannot fully predict. Five independent review rounds on PR #16 each found new bypasses
(path spellings, URI forms, brace and quote readings, argument splits, link roots); each was
fixed and kept as a test, and the next round still found more. The final review (round 6,
2026-12-17) found two more, both fixed: an intermediate segment of a path split over several
arguments whose brace expansion overflowed was treated as plain text (now every component of
every root counts), and only wildcard or brace lines of a multi-line value were checked (now
every line, split at `\n`, `\r`, NEL, U+2028 and U+2029, is checked as a path and as a pattern;
the first 256 lines are resolved through links, later lines lexically). There is no further
review round by owner decision; string matching remains defence in depth. Treat a clean check
as "this call did not obviously name the gateway's state", never as "this call cannot reach
it".

The real control is the OS boundary: run the agent under a separate non-admin account, and
put ACLs (or Unix modes) on the gateway home, the policy, the keys, the audit log and the
gateway binary so that account cannot read or write them. This is the same root cause and the
same fix the repository's own escalations record for GitHub: the agents act as the admin, so
admin-bound protections do not bind them ([E1](../ESCALATION.md#e1-s0-phase-0-red-team-f1-every-merge-is-an-admin-bypass),
[E7](../ESCALATION.md#e7-s1-phase-0-red-team-f2--f3-verifier-round-2-the-agents-can-move-or-delete-the-oracle-tag):
a separate non-admin identity for agents). Until that separation exists on the host, a
same-user process outside the gateway is not stopped by anything in this document.
