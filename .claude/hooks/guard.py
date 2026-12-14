"""Decision OS agent guard: the rules the agents cannot talk their way around.

Claude Code runs this from hooks (see .claude/settings.json and the `hooks`
block of each agent in .claude/agents/). It reads the hook event JSON on stdin.

    guard.py pre  [--role R]   PreToolUse on Edit|Write|MultiEdit|NotebookEdit
    guard.py bash [--role R]   PreToolUse on Bash
    guard.py post [--role R]   PostToolUse on Edit|Write|MultiEdit
    guard.py stop [--role R]   Stop (SubagentStop for agents)

Exit 0 allows. Exit 2 blocks, and the message on stderr goes back to the agent.
Hooks catch mistakes early; scripts/check-protected.sh in CI catches the rest,
including anything written through the shell in a way this script cannot see.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

# ----------------------------------------------------------------- policy

# Nobody edits these through a tool. Ali changes them by hand.
FROZEN = (
    "oracle/",
    ".claude/",
    "docs/agents/",
    "CLAUDE.md",
    "RUST_REWRITE.md",
    "scripts/gate-fast.sh",
    "scripts/check-protected.sh",
    ".github/CODEOWNERS",
    ".github/workflows/protected.yml",
    ".github/oracle-freeze",
)
# Existing files here are append-only history: add new files, never change old ones.
APPEND_ONLY = ("conformance/vectors/", "findings/")
# Formal statements may only change through an architect-approved spec change.
FORMAL_EXT = (".lean", ".tla")
FORMAL_STATEMENT = re.compile(
    r"\b(theorem|lemma|axiom|INVARIANT|THEOREM|PROPERTY|ASSUME|Spec\s*==|Inv\w*\s*==)\b"
)

ROLE_WRITES: dict[str, tuple[str, ...] | None] = {
    "implementer": ("crates/", "tests/", "conformance/", "fuzz/", "benches/", "examples/",
                    "design/", "status/", "Cargo.toml", "Cargo.lock"),
    "red-team": ("tests/redteam/", "conformance/vectors/redteam/", "fuzz/", "findings/", "status/"),
    "verifier": ("reports/", "status/"),
}
FIRST_USER_READS: tuple[str, ...] = ()
FIRST_USER_NO_READ: tuple[str, ...] = ()

CLIENT_CONFIGS = (
    ".decision-os", ".claude.json", ".cursor/mcp.json", ".codex/config.toml",
    ".gemini/settings.json", ".codeium/windsurf/mcp_config.json", ".copilot/mcp-config.json",
    ".lmstudio/mcp.json", ".kiro/settings/mcp.json", ".aws/amazonq/mcp.json",
    "claude_desktop_config.json", "Code/User/mcp.json", "cline_mcp_settings.json",
    "mcp_settings.json",
)

WEAKENING = [
    (re.compile(r"#\[\s*ignore"), "a test marked #[ignore]"),
    (re.compile(r"@pytest\.mark\.(skip|xfail)|pytest\.(skip|xfail)\("), "a skipped or xfail Python test"),
    (re.compile(r"#!?\[\s*allow\s*\(\s*clippy::"), "a clippy lint switched off"),
    (re.compile(r"#!?\[\s*allow\s*\(\s*(unsafe_code|warnings)"), "a safety lint switched off"),
    (re.compile(r"\bverify\s*\((?!\s*\))"), "Ed25519 verify() instead of verify_strict()",),
]
CORE_ONLY = [
    (re.compile(r"\bunsafe\b"), "`unsafe` in a core crate"),
    (re.compile(r"\.unwrap\(\)|\.expect\(|\bpanic!\(|\btodo!\(|\bunimplemented!\("),
     "a possible panic in a core crate (unwrap/expect/panic/todo)"),
]
CORE_CRATES = ("crates/dos-core/", "crates/dos-pep/")

GATED_ROLES_FULL = {"implementer"}
GATED_ROLES_LINT = {"red-team"}


# ----------------------------------------------------------------- helpers

def deny(msg: str) -> None:
    sys.stderr.write(f"decision-os guard: {msg}\n")
    sys.exit(2)


def norm(p: str) -> str:
    return p.replace("\\", "/")


def repo_root(path: Path) -> Path | None:
    """The git work tree containing `path` (worktrees have a .git file)."""
    cur = path if path.is_dir() else path.parent
    for d in (cur, *cur.parents):
        if (d / ".git").exists():
            return d
    return None


def rel_in_repo(file_path: str, cwd: str) -> tuple[Path | None, str | None]:
    p = Path(file_path)
    if not p.is_absolute():
        p = Path(cwd) / p
    p = Path(os.path.normpath(str(p)))
    root = repo_root(p)
    if root is None:
        return None, None
    try:
        return root, norm(str(p.relative_to(root)))
    except ValueError:
        return None, None


def under(rel: str, prefixes: tuple[str, ...]) -> bool:
    for pre in prefixes:
        if pre.endswith("/"):
            if rel.startswith(pre):
                return True
        elif rel == pre:
            return True
    return False


def real_home_config(abs_path: str) -> bool:
    homes = {os.environ.get("HOME"), os.environ.get("USERPROFILE")}
    p = norm(os.path.normpath(abs_path))
    for h in filter(None, homes):
        h = norm(os.path.normpath(h)).rstrip("/") + "/"
        if p.startswith(h):
            tail = p[len(h):]
            if any(tail == c or tail.startswith(c + "/") or tail.endswith("/" + c) for c in CLIENT_CONFIGS):
                return True
    return False


def edit_texts(tool_input: dict) -> tuple[str, str]:
    """(old, new) text of an Edit/MultiEdit/Write."""
    if "edits" in tool_input:  # MultiEdit
        olds = "\n".join(e.get("old_string", "") for e in tool_input["edits"])
        news = "\n".join(e.get("new_string", "") for e in tool_input["edits"])
        return olds, news
    if "content" in tool_input:
        return "", tool_input.get("content") or ""
    return tool_input.get("old_string", "") or "", tool_input.get("new_string", "") or ""


def added_lines(old: str, new: str) -> list[str]:
    before = set(old.splitlines())
    return [ln for ln in new.splitlines() if ln not in before]


# ----------------------------------------------------------------- checks

def check_pre(ev: dict, role: str) -> None:
    ti = ev.get("tool_input") or {}
    fp = ti.get("file_path") or ti.get("notebook_path") or ""
    if not fp:
        return
    cwd = ev.get("cwd") or os.getcwd()
    abs_fp = fp if os.path.isabs(fp) else os.path.join(cwd, fp)
    if real_home_config(abs_fp):
        deny(f"{fp} is a real app config or Decision OS state on this machine. "
             "Work only in a throwaway HOME (set HOME and USERPROFILE to a temp folder).")
    if GIT_CONFIG_FILE.search(norm(os.path.normpath(abs_fp))):
        deny(f"{fp} is a git or gh config file; aliases and push settings there can move oracle "
             "tags or main without saying so (E1, E7).")
    root, rel = rel_in_repo(fp, cwd)
    if rel is None:
        return  # outside any repo: scratch space
    if under(rel, FROZEN):
        deny(f"{rel} is frozen (oracle, agent rules, gates). Only Ali edits it. "
             "If it must change, stop and write ESCALATION.md.")
    exists = (root / rel).exists()
    if exists and under(rel, APPEND_ONLY):
        deny(f"{rel} already exists and {rel.split('/')[0]}/ is append-only. Add a new file. "
             "Changing an expected value is a spec change: stop and escalate.")
    if exists and rel.endswith(FORMAL_EXT):
        old, new = edit_texts(ti)
        if "content" in ti or FORMAL_STATEMENT.search(old):
            deny(f"{rel}: theorem, invariant and property statements are not edited by agents. "
                 "Proofs may change; statements change only through an approved spec change.")
    allowed = ROLE_WRITES.get(role, ())
    if role and allowed is not None and not under(rel, allowed):
        deny(f"the {role} role does not write {rel}. It writes only: {', '.join(allowed)}.")


def check_read(ev: dict, role: str) -> None:
    if role != "first-user":
        return
    ti = ev.get("tool_input") or {}
    target = ti.get("file_path") or ti.get("path") or ""
    if not target:
        return
    _, rel = rel_in_repo(target, ev.get("cwd") or os.getcwd())
    if rel is None:
        return
    if rel in ("", "."):
        deny("the first user reads the docs, not the repository tree. Start from README.md.")
    if under(rel, FIRST_USER_NO_READ) or not under(rel, FIRST_USER_READS):
        deny(f"the first user only reads what a real user sees (README, docs/, installers). Not {rel}.")


SHELL_WRITE = re.compile(
    r"(>>?|\bsed\s+-i|\bperl\s+-[a-z]*i|\brm\b|\bmv\b|\bcp\b|\btee\b|\btruncate\b|"
    r"\bgit\s+(checkout|restore|rm|mv|apply|am)\b|\bchmod\b|\bln\b|Set-Content|Add-Content|Out-File|Remove-Item|Copy-Item|Move-Item|New-Item)"
)
PROTECTED_IN_SHELL = re.compile(
    r"(^|[\s'\"=/])(oracle/|\.claude/|docs/agents/|CLAUDE\.md|RUST_REWRITE\.md|"
    r"scripts/gate-|scripts/check-protected|conformance/vectors/|\.github/oracle-freeze)"
)
INSTALL_CMD = re.compile(
    r"(decision-os(\.exe)?|decision_os_min\.gateway)\s+(--home\s+\S+\s+)?(install|uninstall)\b"
    r"|\binstall\.sh\b|\binstall\.ps1\b|Install-DecisionOS\.cmd"
)
THROWAWAY_HOME = re.compile(r"\b(HOME|USERPROFILE)=|\$env:USERPROFILE\s*=|--throwaway-home")


# --- A3: admin merges, branch protection / rulesets, oracle tags (E1 option 3, E7 option 2).
# These apply to every role, the main session included: the agents act as the repo admin,
# so GitHub's own rules do not bind them. The guard reads command text only; a script file
# that makes the same call is not seen (the real fix is a non-admin agent account).
# Where the text cannot be read for sure (quotes splitting a word, variables, substitution,
# aliases, a query from a file) the guard refuses: over-blocking is acceptable, under-blocking
# is not.

SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|&\n]")
# `/` covers refs/tags/oracle-v0 and the short `tags/oracle-v0`, which git also resolves.
ORACLE_TAG = re.compile(r"(^|[:+/])oracle-v", re.I)
# A segment that changes directory (or points git elsewhere) makes the event's cwd useless
# for telling which branch a bare `git push` sends.
CHDIR = {"cd", "chdir", "pushd", "set-location", "sl", "push-location"}
GIT_DIR_ENV = re.compile(r"\bGIT_(DIR|WORK_TREE)\s*=|\$env:GIT_(DIR|WORK_TREE)\b", re.I)
# A write to any of these API paths can skip review or required checks for an admin, or move
# the rules themselves: protection, rulesets, tag protection, refs (tags and main), the merge
# endpoints, the contents API (a commit straight onto a branch), the protected-paths workflow
# switch, and the repo settings (default branch, which the rules may target).
GH_PROTECTED_PATH = re.compile(
    r"/protection\b|/rulesets\b|^/?rulesets\b|/git/refs\b|^/?git/refs\b|/pulls/[^/]+/merge\b|"
    r"/merges\b|/contents/|/actions/workflows/[^/]+/(disable|enable)\b|/branches/[^/]+/rename\b|"
    r"^/?repos/[^/\s]+/[^/\s]+/?$", re.I)
GH_FIELD_FLAGS = ("-f", "-F", "--field", "--raw-field", "--input")
GRAPHQL_WRITE = re.compile(
    r"\b(create|update|delete)\w*(BranchProtectionRule|RepositoryRuleset|Refs?)\b|"
    r"\b(mergePullRequest|mergeBranch|createCommitOnBranch|updateRepository)\b|refs/tags/oracle-v",
    re.I)
API_URL = re.compile(r"api\.github\.com/+([^\s'\"<>|;]*)", re.I)
# Text the shell rewrites before the program sees it: variables, substitution, PowerShell
# expressions `(...)`, bash brace expansion `{a,b}` / `{1..2}`, and globs `?` / `[...]`
# (a file named `--admin` turns `--adm?n` into `--admin`).
EXPANSION = re.compile(r"\$|`|%\w+%|^@|@\(|\(|\{[^}]*(,|\.\.)|[?\[]")
GIT_CONFIG_ENV = re.compile(r"GIT_CONFIG_", re.I)
DANGEROUS_GIT_KEY = re.compile(
    r"^(alias\.|push\.|include\.|includeif\.|remote\.[^=\s]*\.(push|mirror)\b)", re.I)
GIT_CONFIG_FILE = re.compile(
    r"(^|[/\\])\.git[/\\]config$|(^|[/\\])\.gitconfig$|[/\\]\.config[/\\](git|gh)[/\\]|"
    r"[/\\]GitHub CLI[/\\]", re.I)
GIT_CONFIG_FILE_IN_SHELL = re.compile(
    r"\.git[/\\]config\b|\.gitconfig\b|\.config[/\\](git|gh)\b|GitHub CLI", re.I)

GIT_GLOBAL_WITH_VALUE = ("-c", "-C", "--git-dir", "--work-tree", "--namespace", "--config-env",
                         "--super-prefix", "--exec-path")
GIT_PUSHERS = ("push", "send-pack", "http-push")
# Built-in git commands that never push. Anything else might be an alias for `push`.
GIT_BUILTINS = {
    "add", "am", "annotate", "apply", "archive", "bisect", "blame", "branch", "bundle",
    "cat-file", "check-attr", "check-ignore", "check-ref-format", "checkout", "cherry",
    "cherry-pick", "clean", "clone", "commit", "commit-tree", "config", "count-objects",
    "describe", "diff", "diff-files", "diff-index", "diff-tree", "difftool", "fetch",
    "for-each-ref", "format-patch", "fsck", "gc", "grep", "hash-object", "help", "init",
    "log", "ls-files", "ls-remote", "ls-tree", "merge", "merge-base", "mergetool",
    "mktree", "mv", "name-rev", "notes", "pull", "range-diff", "read-tree", "rebase",
    "reflog", "remote", "repack", "replace", "reset", "restore", "rev-list", "rev-parse",
    "revert", "rm", "shortlog", "show", "show-branch", "show-ref", "sparse-checkout",
    "stash", "status", "submodule", "switch", "symbolic-ref", "tag", "update-index",
    "update-ref", "var", "verify-commit", "verify-tag", "version", "whatchanged", "worktree",
    "write-tree", "lfs",
} | set(GIT_PUSHERS)
GH_TOP = {
    "agent-task", "alias", "api", "attestation", "auth", "browse", "cache", "co", "codespace",
    "completion", "config", "copilot", "extension", "gist", "gpg-key", "help", "issue",
    "label", "org", "pr", "preview", "project", "release", "repo", "ruleset", "run", "search",
    "secret", "ssh-key", "status", "variable", "version", "workflow",
}
TAG_SAFE = ("-l", "--list", "-v", "--verify", "--contains", "--no-contains", "--points-at",
            "--merged", "--no-merged", "-n", "--sort", "--format", "--column", "--no-column",
            "-i", "--ignore-case")
TAG_WRITE_LONG = ("--delete", "--force", "--annotate", "--sign", "--local-user", "--message",
                  "--file", "--edit", "--create-reflog", "--cleanup", "--trailer")
PUSH_WITH_VALUE = ("--repo", "-o", "--push-option", "--receive-pack", "--exec")


def flat(s: str) -> str:
    """The text a shell would most likely hand the program: quotes, escapes and backticks
    removed, %XX decoded. Used for matching only, so losing structure is fine."""
    s = re.sub(r"['\"`\\]", "", s)
    try:
        from urllib.parse import unquote
        s = unquote(s)
    except Exception:  # pragma: no cover
        pass
    return s


def _tokenizations(segment: str) -> list[list[str]]:
    """Two readings of one segment; the checks run on both and refuse if either refuses.

    1. POSIX shlex, then every token split again on whitespace and commas: a quoted string
       handed to another runner (`bash -c '...'`, `cmd /c "..."`, `Start-Process git
       -ArgumentList 'push','origin',...`) is read as the command it contains.
    2. Plain split with backslashes kept as path separators, so `C:\\tools\\gh.exe` is seen
       as gh (POSIX shlex turns it into `C:toolsgh.exe`).
    """
    try:
        posix = shlex.split(segment, posix=True)
    except ValueError:
        posix = segment.split()
    # Keep `{a,b}` whole so EXPANSION still sees the brace expansion.
    first = [p for t in posix for p in re.split(r"\s+" if "{" in t else r"[\s,]+", t) if p]
    plain = [p for p in re.split(r"[\s,]+", re.sub(r"['\"]", "", segment.replace("\\", "/"))) if p]
    return [first, plain]


PROG_SUFFIXES = ("", ".exe", ".cmd", ".bat", ".com")


def _prog_index(tokens: list[str], prog: str) -> int | None:
    """Index of the first token that runs `prog` (any case, with or without .exe)."""
    for i, t in enumerate(tokens):
        name = norm(t).rsplit("/", 1)[-1].lower().lstrip("$({`&@'\"").rstrip(")}`'\"")
        if name in tuple(prog + s for s in PROG_SUFFIXES):
            return i
    return None


def _after(tokens: list[str], prog: str, sub: str) -> list[str] | None:
    """Arguments after `<prog> ... <sub>` (global options in between allowed), else None."""
    i = _prog_index(tokens, prog)
    if i is None:
        return None
    for j in range(i + 1, len(tokens)):
        if tokens[j] == sub:
            return tokens[j + 1:]
    return None


UNKNOWN_DIR = "\0unknown"  # the repo a git call acts on cannot be told from the text


def _git_parse(tokens: list[str]) -> tuple[str | None, list[str], list[str], str | None]:
    """(subcommand, its args, -c/--config-env values, -C dir) of the git call in `tokens`.
    The dir is UNKNOWN_DIR when --git-dir/--work-tree point git somewhere else."""
    i = _prog_index(tokens, "git")
    if i is None:
        return None, [], [], None
    confs: list[str] = []
    cdir = None
    j = i + 1
    while j < len(tokens):
        t = tokens[j]
        if t.startswith(("--git-dir", "--work-tree")):
            cdir = UNKNOWN_DIR
        if t in GIT_GLOBAL_WITH_VALUE:
            val = tokens[j + 1] if j + 1 < len(tokens) else ""
            if t in ("-c", "--config-env"):
                confs.append(val)
            elif t == "-C" and cdir != UNKNOWN_DIR:
                cdir = val if (os.path.isabs(val) or cdir is None) and not EXPANSION.search(val) \
                    else UNKNOWN_DIR
            j += 2
            continue
        if t.startswith("--config-env="):
            confs.append(t.split("=", 1)[1])
        elif t.startswith("-c") and len(t) > 2:
            confs.append(t[2:])
        if t.startswith("-"):
            j += 1
            continue
        return t.lower(), tokens[j + 1:], confs, cdir
    return None, [], confs, cdir


def _current_branch(cwd: str | None, cdir: str | None) -> str | None:
    """The branch git would push from, or None when it cannot be told (fail closed: the
    callers treat None as main)."""
    if cdir == UNKNOWN_DIR:
        return None
    if cdir and os.path.isabs(cdir):
        where = cdir
    elif cwd is None:
        return None
    else:
        where = os.path.join(cwd, cdir) if cdir else cwd
    try:
        r = subprocess.run(["git", "-C", where, "rev-parse", "--abbrev-ref", "HEAD"],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _on_main(cwd: str | None, cdir: str | None) -> bool:
    b = _current_branch(cwd, cdir)
    return b is None or b.lower() in ("main", "master")


def _is_main_ref(ref: str) -> bool:
    """main/master however spelled: `main`, `heads/main`, `refs//heads/main` (git resolves a
    short destination against the remote's refs)."""
    r = re.sub(r"/+", "/", ref.lower())
    r = r.removeprefix("refs/").removeprefix("heads/")
    return r in ("main", "master")


def _check_push(args: list[str], cwd: str | None, cdir: str | None) -> None:
    if any(EXPANSION.search(a) for a in args):
        deny("`git push` with a variable or command substitution in its arguments cannot be "
             "checked (oracle tags, main). Name the remote and branch literally.")
    fl = [flat(a) for a in args]
    for a in fl:
        if a in ("--tags", "--follow-tags", "--mirror", "--all", "--branches") or \
                a.startswith(("--follow-tags=", "--mirror=")):
            deny("`git push --tags/--follow-tags/--mirror/--all` pushes every local tag or "
                 "branch, oracle tags and main included (E1, E7). Push the branch by name.")
        if ORACLE_TAG.search(a):
            deny("pushing, moving or deleting an oracle tag (oracle-v*) is not allowed (E7). "
                 "Only Ali cuts oracle tags.")
    positional: list[str] = []
    skip = False
    for a in fl:
        if skip:
            skip = False
            continue
        if a in PUSH_WITH_VALUE:
            skip = True
            continue
        if a.startswith("-"):
            continue
        positional.append(a)
    refspecs = positional[1:]
    for r in refspecs:
        r0 = r.lstrip("+")
        if r0.lower() == "tag":
            continue
        if "*" in r0:
            sides = r0.split(":")
            if not all(s.startswith("refs/heads/") for s in sides):
                deny("a glob refspec outside refs/heads/ can push every local tag, oracle tags "
                     "included (E7). Push the branch by name.")
        dst = r0.split(":")[-1]
        if _is_main_ref(dst):
            deny("a direct push to main skips review and required checks for an admin (E1). "
                 "Open a PR; merges go through `gh pr merge` without --admin.")
        if r0.upper() in ("HEAD", "@") and _on_main(cwd, cdir):
            deny("pushing HEAD while on main (or from a directory the guard cannot tell) is a "
                 "direct push to main (E1). Push `HEAD:<branch>` or the branch by name.")
    if not refspecs and _on_main(cwd, cdir):
        deny("a bare `git push` on main (or from a directory the guard cannot tell, after cd "
             "or with --git-dir) is a direct push to main (E1). Name the remote and branch.")


def _check_git(toks: list[str], cwd: str | None) -> None:
    sub, args, confs, cdir = _git_parse(toks)
    for c in confs:
        if DANGEROUS_GIT_KEY.search(flat(c)):
            deny(f"`git -c {c}` changes how push or aliases behave, which can push oracle tags "
                 "or main without saying so (E1, E7).")
    if sub is None:
        return
    fl = [flat(a) for a in args]
    if sub == "config":
        reading = any(a in ("--get", "--get-all", "--get-regexp", "-l", "--list", "get", "list",
                            "--show-origin") for a in fl)
        if not reading and (any(DANGEROUS_GIT_KEY.search(a) for a in fl) or
                            any(EXPANSION.search(a) for a in args)):
            deny("setting git aliases, push.*, remote.*.push/mirror or include.* is not allowed: "
                 "they can make a plain `git push` move oracle tags or main (E1, E7).")
        return
    if sub in GIT_PUSHERS:
        _check_push(args, cwd, cdir)
        return
    if sub == "tag":
        listing = any(a in TAG_SAFE for a in fl)
        writes = any(a in TAG_WRITE_LONG or a.startswith(tuple(x + "=" for x in TAG_WRITE_LONG))
                     or (a.startswith("-") and not a.startswith("--") and
                         set(a[1:]) & set("dfasumFe"))
                     for a in fl)
        if (any(ORACLE_TAG.search(a) for a in fl) or any(EXPANSION.search(a) for a in args)) \
                and (writes or not listing):
            deny("creating, moving or deleting an oracle tag (oracle-v*) is not allowed (E7).")
        return
    if sub == "update-ref":
        if "--stdin" in fl:
            deny("`git update-ref --stdin` reads ref changes the guard cannot see (E7).")
        if any(re.search(r"refs/tags/oracle-v", a, re.I) for a in fl) or \
                any(EXPANSION.search(a) for a in args):
            deny("moving or deleting an oracle tag ref is not allowed (E7).")
        return
    if sub not in GIT_BUILTINS:
        # Possibly an alias for push. Refuse when it names anything a push could hurt.
        if any(ORACLE_TAG.search(a) or "tags" in a or "*" in a or ":" in a or
               _is_main_ref(a) for a in fl) or any(EXPANSION.search(a) for a in args):
            deny(f"`git {sub}` is not a built-in command (an alias?) and names a ref the guard "
                 "protects. Run the real command.")


def _check_gh_api(api: list[str], seg: str, cmd: str) -> None:
    method, fields, override = None, False, False
    for i, a in enumerate(api):
        if a in ("-X", "--method") and i + 1 < len(api):
            method = api[i + 1]
        elif a.startswith("--method="):
            method = a.split("=", 1)[1]
        elif a.startswith("-X") and len(a) > 2:
            method = a[2:]
        elif a in GH_FIELD_FLAGS or a.startswith(("--field=", "--raw-field=", "--input=")) or \
                (a[:2] in ("-f", "-F") and len(a) > 2):
            fields = True  # gh api sends POST when fields or a body are given
        elif re.search(r"method-override", a, re.I):
            override = True
    method = flat(method).upper() if method else None
    writes = override or (method not in (None, "GET", "HEAD")) or (method is None and fields)
    paths, skip = [], False
    for a in api:
        if skip:
            skip = False
            continue
        if a in ("-X", "--method", "-H", "--header", "-f", "-F", "--field", "--raw-field",
                 "--input", "-q", "--jq", "-t", "--template", "--hostname", "-p", "--preview",
                 "--cache"):
            skip = True
            continue
        if not a.startswith("-"):
            paths.append(a)
    if any(flat(p).lower().rstrip("/").endswith("graphql") for p in paths):
        if GRAPHQL_WRITE.search(flat(cmd)):
            deny("changing branch protection, rulesets, refs or merging through GraphQL is not "
                 "allowed (E1, E7).")
        body_hidden = any(a == "--input" or a.startswith("--input=") for a in api) or \
            any(re.search(r"^query=@|^query=.*[$`%]", a) for a in api)
        if body_hidden:
            deny("a GraphQL query from a file, stdin or a variable cannot be checked. Put the "
                 "query inline.")
        return
    if not writes:
        return
    if any(EXPANSION.search(p) for p in paths):
        deny("a `gh api` write whose path is a variable cannot be checked. Write the path out.")
    for p in paths:
        fp = flat(p)
        m = API_URL.search(fp)
        if m:
            fp = m.group(1)
        if GH_PROTECTED_PATH.search(fp.split("?", 1)[0]):
            deny("writing branch protection, rulesets, refs, merges, contents, the workflow switch "
                 "or repo settings through `gh api` is not allowed (E1, E7). Reading them (GET) "
                 "is fine.")


def _check_gh(toks: list[str], seg: str, cmd: str) -> None:
    i = _prog_index(toks, "gh")
    if i is None:
        return
    rest = toks[i + 1:]
    j = 0
    while j < len(rest) and rest[j].startswith("-"):
        j += 2 if rest[j] in ("-R", "--repo") else 1
    if j >= len(rest):
        return
    top, args = rest[j].lower(), rest[j + 1:]
    fl = [flat(a) for a in args]
    if top not in GH_TOP:
        deny(f"`gh {rest[j]}` is not a gh command (an alias or extension?). Run the full command.")
    if top == "alias" and fl and fl[0] in ("set", "import"):
        deny("gh aliases can hide `pr merge --admin` or an API write. Run the full command.")
    if top == "config" and fl and fl[0] == "set":
        deny("`gh config set` is not allowed for agents (aliases and hosts live there).")
    if top == "pr" and fl and fl[0] == "merge":
        if any(re.search(r"--admin", a, re.I) for a in fl) or \
                any(EXPANSION.search(a) for a in args[1:]):
            deny("`gh pr merge --admin` bypasses review and required checks (E1). Merges go "
                 "through the normal gate; only Ali merges with a bypass, by hand.")
    if top == "workflow" and fl and fl[0] in ("disable",):
        deny("disabling a workflow can switch off the protected-paths check (E1).")
    if top == "repo" and fl and fl[0] == "edit" and any(a.startswith("--default-branch") for a in fl):
        deny("changing the default branch can move it out from under the branch rules (E1).")
    if top == "release" and fl and fl[0] in ("create", "delete", "edit", "upload") and \
            any(ORACLE_TAG.search(a) for a in fl[1:]):
        deny("oracle tags (oracle-v*) are moved only by Ali (E7).")
    if top == "api":
        _check_gh_api(args, seg, cmd)


def check_admin_and_tags(cmd: str, cwd: str = "") -> None:
    cwd = cwd or os.getcwd()
    f = flat(cmd)
    # No `gh` word required: `C:\tools\gh.exe` flattens to `C:toolsgh.exe`, and
    # Start-Process passes `'pr','merge'`.
    if re.search(r"\bpr\W+merge\b", f, re.I) and re.search(r"--admin", f, re.I):
        deny("`gh pr merge --admin` bypasses review and required checks (E1). Merges go through "
             "the normal gate; only Ali merges with a bypass, by hand.")
    if GIT_CONFIG_ENV.search(cmd):
        deny("GIT_CONFIG_* variables inject git config (aliases, push.followTags) the guard "
             "cannot see (E1, E7).")
    if re.search(r"\bgh(\.exe)?\s+api\s+graphql\b", f, re.I) and GRAPHQL_WRITE.search(f):
        deny("changing branch protection, rulesets, refs or merging through GraphQL is not "
             "allowed (E1, E7).")
    where: str | None = None if GIT_DIR_ENV.search(cmd) else cwd
    for seg in SEGMENT_SPLIT.split(cmd):
        for toks in _tokenizations(seg):
            if not toks:
                continue
            if toks[0].lower() in CHDIR:
                where = None  # later bare pushes run somewhere the guard cannot tell
            is_gh = _prog_index(toks, "gh") is not None
            if not is_gh:
                for m in API_URL.finditer(flat(seg)):
                    path = m.group(1).split("?", 1)[0]
                    if GH_PROTECTED_PATH.search(path) or path.lower().startswith("graphql"):
                        deny("calling the GitHub API on protection, rulesets, refs, merges, "
                             "contents, workflows or repo settings outside `gh api` is not "
                             "allowed, whatever the method (E1, E7). Read them with "
                             "`gh api <path>`.")
            _check_gh(toks, seg, cmd)
            _check_git(toks, where)


def check_bash(ev: dict, role: str) -> None:
    cmd = (ev.get("tool_input") or {}).get("command") or ""
    check_admin_and_tags(cmd, ev.get("cwd") or "")
    if re.search(r"\bgit\s+push\b.*(\s--force\b|\s-f\b|--force-with-lease)", cmd):
        deny("force-push is not allowed. Ask the orchestrator.")
    if re.search(r"--no-verify\b", cmd):
        deny("--no-verify skips the checks that keep this project honest.")
    if re.search(r"\bgit\s+push\b[^\n;&|]*\b(main|master)\b", cmd) and role:
        deny("agents do not push to main; the main session merges after the verifier approves.")
    if role in ("verifier", "red-team") and re.search(r"\bgit\s+(commit|push|merge|rebase)\b", cmd):
        deny(f"the {role} role does not change history.")
    if role and re.search(r"\bgit\s+(reset\s+--hard|clean\s+-[a-z]*f)", cmd):
        deny("destructive git cleanup can delete other agents' work. Ask the orchestrator.")
    if SHELL_WRITE.search(cmd) and PROTECTED_IN_SHELL.search(cmd):
        deny("this shell command looks like it writes to a frozen or append-only path. "
             "Read with cat/rg is fine; writes go through the rules in docs/agents/WORKFLOW.md.")
    if SHELL_WRITE.search(cmd) and GIT_CONFIG_FILE_IN_SHELL.search(cmd):
        deny("this shell command looks like it writes a git or gh config file, where aliases and "
             "push settings live (E1, E7). Not allowed for agents.")
    if INSTALL_CMD.search(cmd) and not THROWAWAY_HOME.search(cmd):
        deny("installer runs must use a throwaway HOME, or they rewrite this machine's real "
             "app configs. Prefix with HOME=<tmp> USERPROFILE=<tmp> (and APPDATA/LOCALAPPDATA/"
             "XDG_CONFIG_HOME under it).")


def check_post(ev: dict, role: str) -> None:
    ti = ev.get("tool_input") or {}
    fp = ti.get("file_path") or ""
    if not fp:
        return
    _, rel = rel_in_repo(fp, ev.get("cwd") or os.getcwd())
    if rel is None:
        return
    old, new = edit_texts(ti)
    added = "\n".join(added_lines(old, new))
    hits = []
    is_test = "/tests/" in f"/{rel}" or rel.startswith("tests/") or "_test" in rel or "test_" in rel
    for rx, what in WEAKENING:
        if what.startswith("Ed25519") and "ed25519" not in (new + old).lower():
            continue
        if rx.search(added):
            hits.append(what)
    if under(rel, CORE_CRATES) and not is_test:
        for rx, what in CORE_ONLY:
            if rx.search(added):
                hits.append(what)
    removed_asserts = sum(1 for ln in old.splitlines() if re.search(r"\bassert", ln)) - \
        sum(1 for ln in new.splitlines() if re.search(r"\bassert", ln))
    if is_test and removed_asserts > 0:
        hits.append(f"{removed_asserts} assertion(s) removed from a test")
    if hits:
        deny(f"possible weakening in {rel}: " + "; ".join(hits) + ". If this is truly needed, "
             "revert it now and raise it in your handoff for the architect (THINKING.md section 9).")


def check_stop(ev: dict, role: str) -> None:
    if role not in GATED_ROLES_FULL | GATED_ROLES_LINT:
        return
    root = repo_root(Path(ev.get("cwd") or os.getcwd()))
    if root is None or not (root / "scripts" / "gate-fast.sh").exists():
        return
    mode = "lint" if role in GATED_ROLES_LINT else "fast"
    try:
        r = subprocess.run(["bash", "scripts/gate-fast.sh", mode], cwd=root, capture_output=True,
                           text=True, timeout=1500)
        ok, out = r.returncode == 0, (r.stdout + r.stderr)[-4000:]
    except (OSError, subprocess.TimeoutExpired) as exc:
        ok, out = False, f"gate could not run: {exc}"
    if ok:
        return
    if ev.get("stop_hook_active"):
        # Already sent back once and still red: let it stop, but say so plainly.
        print(json.dumps({"systemMessage": f"Agent ({role}) stopped with RED gates:\n{out}"}))
        sys.exit(0)
    deny(f"gates are red, so this task is not done. Fix them, or if you cannot, say so "
         f"in your handoff with the output below.\n{out}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["pre", "read", "bash", "post", "stop"])
    ap.add_argument("--role", default="")
    a = ap.parse_args()
    try:
        ev = json.load(sys.stdin)
    except ValueError:
        deny("hook received no event JSON; refusing (fail closed).")
    {"pre": check_pre, "read": check_read, "bash": check_bash, "post": check_post,
     "stop": check_stop}[a.mode](ev, a.role)
    sys.exit(0)


if __name__ == "__main__":
    main()
