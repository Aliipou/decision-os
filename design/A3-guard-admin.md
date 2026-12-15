# A3: guard.py refuses admin merges, branch-protection edits and oracle tag moves

Owner task (2026-12-14). Closes the guard half of E1 (option 3) and E7 (option 2).

## Goal

`guard.py bash` refuses, for every role including the main session:

1. `gh pr merge ... --admin` (the bypass that also skips required checks).
2. Changing or deleting branch protection or rulesets: `gh api` on `.../protection...` or
   `.../rulesets...` with a write method (`-X`/`--method` other than GET, or an implicit POST
   from `-f`/`-F`/`--field`/`--raw-field`/`--input`), GraphQL branch-protection or ruleset
   mutations, and `curl`/`Invoke-RestMethod`/`Invoke-WebRequest` writes to those API paths.
3. Pushing, deleting or moving an oracle tag (`oracle-v*`): `git push` of any refspec naming an
   oracle tag (including `:refs/tags/oracle-v0`, `--delete`, `+oracle-v0`), `git push --tags`,
   `--follow-tags` and `--mirror` (they push every local tag, so a moved oracle tag goes too),
   `git tag` creating, forcing or deleting `oracle-v*`, `git update-ref` on `refs/tags/oracle-v*`,
   `gh api` writes to `git/refs/tags/oracle-v*`, and `gh release create|delete|edit oracle-v*`.

Reads stay allowed: `gh api .../protection` (GET), `gh pr merge 5 --squash`, `git tag --list
'oracle-v*'`, `git fetch --tags`, pushing an ordinary branch (also `oracle-change/x`).

The hooks also match the `PowerShell` tool, not only `Bash`: on Windows the agents run shell
commands through PowerShell, which bypassed every bash rule (`settings.json` and the three agent
files: matcher `Bash|PowerShell`).

## Approaches

A. Extend the existing whole-command regexes. Short, but `--admin` in a PR body or a branch named
   `oracle-vision` would be hard to tell apart, and refspec forms multiply.
B. Split the command into segments (`;`, `&&`, `||`, `|`, newline), tokenize each with `shlex`
   (falling back to whitespace split on bad quoting) and look at the `gh`/`git`/`curl` argv.
   Where tokenizing could be evaded (command substitution), fall back to the cautious side.

Choice: B, with a whole-command fallback for `gh pr merge` + `--admin` (any `--admin` in a
command that runs `gh pr merge` is refused, even inside `$(...)`). Over-blocking is acceptable;
under-blocking is not.

## Failure modes (each must refuse)

- `--admin` before or after the PR number; `-XDELETE`, `--method=PUT`, `-X delete` (case);
  implicit POST by fields; `enforce_admins`, `required_status_checks` sub-paths; `rulesets/<id>`.
- Tag deletes through `git push origin :oracle-v0`, `git push -d origin oracle-v0`,
  `git push origin refs/tags/oracle-v0`, `HEAD:refs/tags/oracle-v1`, `git -C dir push ...`.
- The same commands through the PowerShell tool.

Known limit: the guard sees only command text. A script file that runs `gh api -X DELETE` is not
seen; the real control is a non-admin agent account (E1/E7 option 1). Stated, not hidden.

## Test plan

`tests/kit/test_guard_a3.py`: runs `guard.py bash` (and `--role implementer`) as a subprocess with
the hook JSON; every refusal case expects exit 2, every read case exit 0; one case per tool name
(`Bash`, `PowerShell`) and a check that every shell hook matcher in `.claude/` includes
`PowerShell`.

## Review round (2026-12-14): bypasses found and closed

A self-review tried ~120 spellings against the first version; 74 got through. Each is now a
failing-then-passing case in `tests/kit/test_guard_a3_bypass.py`:

1. Case and quoting: `GH pr merge` (Windows resolves commands case-insensitively),
   `--ADMIN`, `--ad''min`, `--ad"min"`, `--adm\in`, ``--adm`in``. Matching now runs on a
   flattened copy (quotes, escapes, backticks removed, %XX decoded), case-insensitive.
2. Variables, splatting, `%VAR%` in `gh pr merge` arguments: refused (cannot be read).
3. gh aliases: any non-builtin `gh` top-level command, `gh alias set|import`, `gh config set`.
4. Admin merges without `--admin`: REST `pulls/N/merge`, `merges`, `contents/` and
   `git/refs/heads/main` writes, GraphQL `mergePullRequest`, `mergeBranch`,
   `createCommitOnBranch`. An admin skips required checks on all of them.
5. Direct push to main (`HEAD:main`, `x:refs/heads/main`, bare `git push` or `HEAD` while on
   main, `--all`/`--branches`): now refused for every role, the main session included.
6. GraphQL `deleteRef`/`updateRef`/`updateRefs`/`createRef` (tag moves by node id) and queries
   from a file, stdin or a variable.
7. HTTP clients: `-Method:Put`, `-Me Delete`, `-CustomMethod`, `curl -sXDELETE`, `-T`,
   `-d@file`, `%70rotection`, wget, python, httpie. Any non-`gh` command naming a protected
   `api.github.com` path is refused whatever the method; reads go through `gh api`.
8. Tag protection, `gh workflow disable`, `actions/workflows/*/disable`, default branch change.
9. Glob refspecs outside `refs/heads/` (`refs/tags/*`, `+refs/tags/*`, `*:*`).
10. Tag name through a variable, substitution or `%VAR%` in `git push`: refused.
11. Git config that changes push without naming the tag: `git -c alias.*|push.*|remote.*.push|
    remote.*.mirror|include.*`, the same keys through `git config` (reads allowed),
    `GIT_CONFIG_*` env vars, git aliases (non-builtin subcommand naming a ref),
    `git send-pack`, and shell or tool writes to `.git/config`, `.gitconfig`, gh's config.
12. `git tag -l -d oracle-v0` (list flag next to a write flag), `git update-ref --stdin`.

## Review round 2 (2026-12-14): 29 more bypasses closed

A second pass found these, each now a case in `tests/kit/test_guard_a3_round2.py` (run
through both the `Bash` and `PowerShell` tool names):

1. Short ref names git resolves: `tags/oracle-v0`, `:tags/oracle-v0`. The tag pattern now
   matches `oracle-v` after `/` too (over-blocks a branch `x/oracle-vision`).
2. Shell rewriting: bash brace expansion (`--ad{min,}`), globs (`--adm?n` with a file named
   `--admin`), PowerShell expressions (`('--ad'+'min')`). These count as unreadable.
3. A command inside a string for another runner: `bash -c '...'`, `cmd /c "..."`,
   `Start-Process git -ArgumentList 'push','origin',...`. Tokens are split again on
   whitespace and commas.
4. Windows paths: POSIX shlex turned `C:\tools\gh.exe` into `C:toolsgh.exe`. Every segment
   is now also read with backslashes kept as separators; `.cmd`/`.bat`/`.com` count too.
   The whole-command `--admin` check no longer needs the word `gh`.
5. main spelled `heads/main`, `refs//heads/main`.
6. A bare `git push` or `git push origin HEAD` after `cd`/`Set-Location`, with
   `--git-dir`/`--work-tree`, `GIT_DIR`, or a relative/variable `-C`: the guard cannot tell
   which branch is checked out there, so it treats it as main. Name the branch.
7. `branches/<b>/rename` through `gh api`.

## Review round 3 (2026-12-15): fail closed on what cannot be parsed

An independent review proved 23 more findings (`tests/kit/test_guard_review_round3.py`,
copied unchanged apart from the repo path). The lead's decision: stop patching a blocklist
case by case. The guard now:

- Splits commands with its own quote-aware scanner, once as bash and once as PowerShell
  (refuse if either reading refuses). It removes line continuations (`\<newline>`,
  backtick-newline), splits on unquoted `; & | newline < > )`, and checks the bodies of
  `$( )`, backtick and `( )` substitutions/subshells as commands of their own. A
  substitution is replaced by a placeholder, so `$(gh auth token)` does not make a `curl`
  segment a gh call.
- Marks each word as dynamic when the shell would rewrite it (variable, substitution,
  expression, splat, glob, brace expansion outside single quotes). Single-quoted text is
  literal, so a GraphQL read with `$owner` inside single quotes is allowed.
- Refuses when the program itself is a variable, expression or call-operator target and the
  command mentions push, merge, refs, tags, oracle, main, the API host or GraphQL.
- Recurses into `bash -c`, `cmd /c`, `powershell -Command`, `Start-Process` payloads; refuses
  inline interpreter code (`python -c`, `node -e`, ...) that mentions those words; refuses
  `powershell -EncodedCommand` (any prefix) outright.
- Matches any API host spelling (case, trailing dot, port, userinfo).
- Refuses glob refspecs whose destination matches `refs/heads/main` (`refs/heads/kit/*`
  stays allowed, a round-1 case), `git branch -f|-m|-d main`, `checkout -B main`, and
  `git update-ref` on main, `origin/main` or HEAD.
- Free text (`--subject`, `--body`, `-m`) is not read for expansion.

`check-protected.sh` now compares with `origin/main` from a fresh fetch, never the local main,
and fails closed when there is no origin/main.

**A command-text guard cannot be complete.** Anything the agent writes to a file and runs, or
builds at run time, is out of its sight. The real control is E1/E7 option 1: agents push with
a non-admin token, so GitHub's own rules bind them.

Still not seen (by design, stated): a script file, a value built from pieces at run time
(`$u = 'https://api.github.com/...prot' + 'ection'`), and any other program the agent writes.
The real control remains a non-admin agent account (E1/E7 option 1).
