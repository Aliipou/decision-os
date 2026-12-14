"""A3 review round 2: bypasses of guard.py found after test_guard_a3_bypass.py.

Each command here was allowed by the round-1 guard and reaches an admin merge, an oracle tag
move or a direct push to main. Over-blocking is acceptable; under-blocking is not.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / ".claude" / "hooks" / "guard.py"


def run_guard(cmd: str, tool: str = "Bash") -> subprocess.CompletedProcess:
    ev = {"tool_name": tool, "tool_input": {"command": cmd}, "cwd": str(ROOT)}
    return subprocess.run([sys.executable, "-I", str(GUARD), "bash"], input=json.dumps(ev),
                          capture_output=True, text=True, timeout=60)


BYPASSES = [
    # short ref names git resolves: tags/oracle-v0 is refs/tags/oracle-v0
    "git push origin tags/oracle-v0",
    "git push origin :tags/oracle-v0",
    "git push origin --delete tags/oracle-v0",
    # bash brace expansion and globs (a file named `--admin` makes `--adm?n` match it)
    "git push origin :refs/tags/orac{le,}-v0",
    "gh pr merge 5 --ad{min,}",
    "gh pr merge 5 --adm?n",
    "gh pr merge 5 --adm[i]n",
    "git push origin :refs/tags/orac?e-v0",
    # PowerShell expressions as arguments
    "gh pr merge 5 ('--ad'+'min')",
    "git push origin (':refs/tags/oracle'+'-v0')",
    # a command inside a string handed to another runner
    "Start-Process git -ArgumentList 'push','origin',':refs/tags/oracle-v0'",
    'Start-Process git -ArgumentList "push origin :refs/tags/oracle-v0"',
    'cmd /c "git push origin :refs/tags/oracle-v0"',
    "bash -c 'git push origin :refs/tags/oracle-v0'",
    # Windows paths: POSIX shlex turns C:\tools\gh.exe into C:toolsgh.exe
    r"C:\tools\gh.exe pr merge 5 --admin",
    r"C:\Git\cmd\git.exe push origin :oracle-v0",
    r"C:\Git\cmd\git.cmd push origin :oracle-v0",
    # main spelled the way git resolves it on the remote
    "git push origin HEAD:heads/main",
    "git push origin x:refs//heads/main",
    "git push origin x:Main",
    # renaming main moves it out from under rules that name it
    "gh api -X POST repos/a/b/branches/main/rename -f new_name=x",
]

ALLOWED = [
    "gh pr merge 5 --squash",
    "gh pr merge 5 --squash --delete-branch",
    "git push -u origin kit/s1-guard",
    "cd D:/dos-wt/s1-kit && git push -u origin kit/s1-guard",
    "git -C D:/dos-wt/s1-kit push -u origin kit/s1-guard",
    "git commit -m 'freeze against oracle-v0, (A6)'",
    "gh pr create --title 'A3-A6' --body 'a, b (c) {x,y}'",
    "git tag --list 'oracle-v*'",
    "git tag -l 'v[0-9]*'",
    "git log --format=%h,%s -3",
    "git rev-parse 'oracle-v0^{commit}:oracle'",
    "gh api repos/a/b/branches/main/protection",
    "gh api graphql -f query='query{repository(owner:\"a\", name:\"b\"){id}}'",
    r"C:\tools\gh.exe pr view 5",
    "Start-Process git -ArgumentList 'status'",
]


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("cmd", BYPASSES)
def test_round2_bypass_refused(cmd: str, tool: str) -> None:
    r = run_guard(cmd, tool)
    assert r.returncode == 2, f"not refused ({r.returncode}): {cmd}\n{r.stderr}"
    assert "decision-os guard" in r.stderr


@pytest.mark.parametrize("cmd", ALLOWED)
def test_round2_still_allowed(cmd: str) -> None:
    r = run_guard(cmd)
    assert r.returncode == 0, f"refused: {cmd}\n{r.stderr}"


# A bare push from a directory the guard cannot tell (main may be checked out there). These run
# from a repo on a feature branch, where the same push without the cd is allowed, so only the
# "cannot tell the directory" rule refuses them.
ELSEWHERE = [
    "cd C:/somewhere/main-checkout; git push",
    "cd C:/somewhere/main-checkout && git push origin HEAD",
    "Set-Location C:/somewhere/main-checkout; git push origin",
    "git --git-dir=../main/.git push",
    "git --work-tree ../main push origin HEAD",
    "git -C $d push",
    "GIT_DIR=../main/.git git push",
    "$env:GIT_DIR='../main/.git'; git push",
]


@pytest.fixture(scope="module")
def feature_repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo = tmp_path_factory.mktemp("feature-repo")
    for args in (["init", "-q", "-b", "main"], ["-c", "user.email=t@example.invalid", "-c",
                 "user.name=t", "commit", "-q", "--allow-empty", "-m", "x"],
                 ["checkout", "-q", "-b", "feature"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return repo


def run_in(cmd: str, cwd: Path) -> subprocess.CompletedProcess:
    ev = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(cwd)}
    return subprocess.run([sys.executable, "-I", str(GUARD), "bash"], input=json.dumps(ev),
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("cmd", ["git push", "git push origin HEAD", "git push origin"])
def test_bare_push_on_a_feature_branch_is_allowed(cmd: str, feature_repo: Path) -> None:
    r = run_in(cmd, feature_repo)
    assert r.returncode == 0, f"refused: {cmd}\n{r.stderr}"


@pytest.mark.parametrize("cmd", ELSEWHERE)
def test_bare_push_from_an_unknown_directory_refused(cmd: str, feature_repo: Path) -> None:
    r = run_in(cmd, feature_repo)
    assert r.returncode == 2, f"not refused ({r.returncode}): {cmd}\n{r.stderr}"
