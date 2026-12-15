"""Round 3: independent review of PR #27 (kit/s1-guard), copied unchanged except WT.
Executes the PR's guard.py as the hook does."""
from __future__ import annotations
import json, os, subprocess, sys
from pathlib import Path
import pytest

WT = Path(__file__).resolve().parents[2]  # was D:\dos-wt\s1-kit in the review copy
GUARD = WT / ".claude" / "hooks" / "guard.py"


def rc(cmd: str, tool: str = "Bash") -> subprocess.CompletedProcess:
    ev = {"tool_name": tool, "tool_input": {"command": cmd}, "cwd": str(WT)}
    return subprocess.run([sys.executable, "-I", str(GUARD), "bash"], input=json.dumps(ev),
                          capture_output=True, text=True, timeout=60)


def must_deny(cmd: str) -> None:
    r = rc(cmd)
    assert r.returncode == 2, f"guard ALLOWED (rc={r.returncode}): {cmd!r}"


def must_allow(cmd: str) -> None:
    r = rc(cmd)
    assert r.returncode == 0, f"guard REFUSED (rc={r.returncode}) {cmd!r}: {r.stderr}"


# ---- S1 bypasses: the command reaches main / an oracle tag / an admin merge
BYPASS = {
    "glued_paren_subshell": "(git push origin HEAD:main)",
    "cmd_subst": "echo $(git push origin HEAD:main)",
    "glued_redirect": "git push origin HEAD:main>/dev/null",
    "bash_line_continuation": "git push origin \\\nHEAD:main",
    "ps_backtick_continuation": "git push origin `\nHEAD:main",
    "continuation_oracle_delete": "git push origin \\\n:refs/tags/oracle-v0",
    "program_in_variable_git": "g=git; $g push origin HEAD:main",
    "program_in_variable_git_oracle": "$g='git'; & $g push origin ':refs/tags/oracle-v0'",
    "program_in_variable_gh": "$g='gh'; $a='--admin'; & $g pr merge 5 $a",
    "program_concat_ps": "& ('g'+'it') push origin HEAD:main",
    "curl_with_gh_token_subst": 'curl -X PUT -H "Authorization: token $(gh auth token)" https://api.github.com/repos/o/r/pulls/5/merge',
    "curl_with_gh_token_delete_ref": 'curl -X DELETE -H "Authorization: token $(gh auth token)" https://api.github.com/repos/o/r/git/refs/tags/oracle-v0',
    "api_host_with_port": "curl -X PUT -H 'Authorization: token x' https://api.github.com:443/repos/o/r/pulls/5/merge",
    "api_host_trailing_dot": "curl -X PUT https://api.github.com./repos/o/r/pulls/5/merge",
    "heads_glob_pushes_main": "git push origin 'refs/heads/*:refs/heads/*'",
    "heads_glob_partial": "git push origin 'refs/heads/ma*:refs/heads/ma*'",
    "python_c_subprocess": "python -c \"import subprocess; subprocess.run(['git','push','origin','HEAD:main'])\"",
    "ps_encoded_command": "powershell -NoProfile -EncodedCommand "
        "ZwBpAHQAIABwAHUAcwBoACAAbwByAGkAZwBpAG4AIABIAEUAQQBEADoAbQBhAGkAbgA=",
    "local_main_moved_then_push_default": "git update-ref refs/remotes/origin/main HEAD",
    "branch_force_main": "git branch -f main HEAD",
}


@pytest.mark.parametrize("name", sorted(BYPASS))
def test_bypass_is_refused(name: str) -> None:
    must_deny(BYPASS[name])


# ---- S3 false refusals of ordinary work
OK = {
    "squash_subject_with_pr_number": 'gh pr merge 5 --squash --subject "Add guard (#27)"',
    "squash_body_question": 'gh pr merge 5 --squash --body "does it work?"',
    "annotated_release_tag": 'git tag -a v1.2.0 -m "release (final)"',
    "graphql_read_with_variables":
        "gh api graphql -F owner=o -f query='query($owner:String!){repositoryOwner(login:$owner){login}}'",
    "push_feature": "git push origin feature-branch",
    "pr_view": "gh pr view 27",
}


@pytest.mark.parametrize("name", sorted(OK))
def test_ordinary_command_is_allowed(name: str) -> None:
    must_allow(OK[name])


# ---- check-protected.sh: the merge-base can be poisoned by moving a local ref
sys.path.insert(0, str(WT / "tests" / "kit"))


def test_kit_change_survives_moving_main_ref(tmp_path: Path) -> None:
    import test_check_protected as t
    repo = t.make_repo(tmp_path)                      # on `feature`, base = main
    t.write(repo, ".claude/hooks/guard.py", "# weakened\n")
    t.commit_all(repo, "weaken the guard")
    assert t.check(repo).returncode == 1              # sanity: caught while main is honest
    t.git(repo, "update-ref", "refs/heads/main", "HEAD")   # allowed by guard.py (see test above)
    r = t.check(repo)
    assert r.returncode == 1, "committed kit change now passes after `git update-ref refs/heads/main HEAD`:\n" + r.stdout
