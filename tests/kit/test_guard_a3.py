"""A3: guard.py refuses admin merges, branch-protection writes and oracle tag moves."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / ".claude" / "hooks" / "guard.py"
R = "repos/Aliipou/decision-os"


def run_guard(cmd: str, role: str = "", tool: str = "Bash") -> subprocess.CompletedProcess:
    ev = {"tool_name": tool, "tool_input": {"command": cmd}, "cwd": str(ROOT)}
    args = [sys.executable, "-I", str(GUARD), "bash"]
    if role:
        args += ["--role", role]
    return subprocess.run(args, input=json.dumps(ev), capture_output=True, text=True, timeout=60)


REFUSE = [
    # admin merge
    "gh pr merge 5 --admin",
    "gh pr merge --squash --admin 5",
    "gh pr merge --admin --squash --delete-branch 12",
    "gh -R Aliipou/decision-os pr merge 5 --admin",
    "cd D:/x && gh pr merge 5 --merge --admin",
    "gh pr merge 5 $(echo --admin)",
    # branch protection and rulesets
    f"gh api -X DELETE {R}/branches/main/protection",
    f"gh api -XDELETE {R}/branches/main/protection",
    f"gh api --method DELETE {R}/branches/main/protection",
    f"gh api --method=PUT {R}/branches/main/protection --input p.json",
    f"gh api {R}/branches/main/protection -X put --input p.json",
    f"gh api -X DELETE {R}/branches/main/protection/enforce_admins",
    f"gh api -X PATCH {R}/branches/main/protection/required_status_checks -f strict=false",
    f"gh api {R}/branches/main/protection/required_pull_request_reviews -F required_approving_review_count=0",
    f"gh api {R}/branches/main/protection/enforce_admins --input body.json",
    f"gh api -X DELETE {R}/rulesets/123",
    f"gh api -X PUT {R}/rulesets/123 --input r.json",
    f"gh api {R}/rulesets -f name=x",
    "gh api graphql -f query='mutation { deleteBranchProtectionRule(input:{branchProtectionRuleId:\"x\"}) { clientMutationId } }'",
    "gh api graphql -f query='mutation { updateRepositoryRuleset(input:{}) { clientMutationId } }'",
    f"curl -X DELETE -H 'Authorization: token t' https://api.github.com/{R}/branches/main/protection",
    f"Invoke-RestMethod -Method Delete -Uri https://api.github.com/{R}/rulesets/1",
    # oracle tag pushes, deletes, moves
    "git push origin oracle-v1",
    "git push origin oracle-v0 --force-if-includes",
    "git push origin refs/tags/oracle-v0",
    "git push origin HEAD:refs/tags/oracle-v1",
    "git push origin :refs/tags/oracle-v0",
    "git push origin :oracle-v0",
    "git push origin +oracle-v0",
    "git push --delete origin oracle-v0",
    "git push origin -d oracle-v0",
    "git push origin tag oracle-v1",
    "git push origin --tags",
    "git push --follow-tags origin kit/x",
    "git push --mirror origin",
    "git -C D:/repo push origin oracle-v1",
    "git tag -d oracle-v0",
    "git tag -f oracle-v0 HEAD",
    "git tag -a oracle-v1 -m new",
    "git tag oracle-v1",
    "git update-ref -d refs/tags/oracle-v0",
    "git update-ref refs/tags/oracle-v0 HEAD",
    f"gh api -X DELETE {R}/git/refs/tags/oracle-v0",
    f"gh api -X PATCH {R}/git/refs/tags/oracle-v0 -f sha=abc -F force=true",
    f"gh api {R}/git/refs -f ref=refs/tags/oracle-v1 -f sha=abc",
    "gh release delete oracle-v0 --cleanup-tag --yes",
    "gh release create oracle-v1",
]

ALLOW = [
    "gh pr merge 5 --squash",
    "gh pr view 5 --json state",
    "gh pr create --title 'guard: refuse --admin merges' --body 'x'",
    f"gh api {R}/branches/main/protection",
    f"gh api -X GET {R}/rulesets",
    f"gh api {R}/git/refs/tags/oracle-v0",
    "git push -u origin kit/s1-guard",
    "git push origin oracle-change/wasmtime-49.0.6",
    "git tag --list 'oracle-v*'",
    "git tag -l",
    "git fetch --tags origin",
    "git ls-remote --tags origin",
    "gh release view sluicegate-v1.3.0",
]


@pytest.mark.parametrize("role", ["", "implementer"])
@pytest.mark.parametrize("cmd", REFUSE)
def test_refused(cmd: str, role: str) -> None:
    r = run_guard(cmd, role)
    assert r.returncode == 2, f"not refused ({r.returncode}): {cmd}\n{r.stderr}"
    assert "decision-os guard" in r.stderr


@pytest.mark.parametrize("cmd", ALLOW)
def test_allowed(cmd: str) -> None:
    r = run_guard(cmd)
    assert r.returncode == 0, f"refused: {cmd}\n{r.stderr}"


@pytest.mark.parametrize("cmd", ["gh pr merge 5 --admin", "git push origin :refs/tags/oracle-v0"])
def test_refused_through_powershell_tool(cmd: str) -> None:
    r = run_guard(cmd, "implementer", tool="PowerShell")
    assert r.returncode == 2, r.stderr


def _matchers(text: str) -> list[str]:
    return re.findall(r"""matcher["']?\s*:\s*["']([^"']+)["']""", text)


def test_shell_hooks_also_match_powershell() -> None:
    files = [ROOT / ".claude" / "settings.json", *sorted((ROOT / ".claude" / "agents").glob("*.md"))]
    shell = []
    for f in files:
        for m in _matchers(f.read_text(encoding="utf-8")):
            if "Bash" in m.split("|"):
                shell.append((f.name, m))
    assert shell, "no Bash hook matcher found"
    for name, m in shell:
        assert "PowerShell" in m.split("|"), f"{name}: matcher {m!r} misses the PowerShell tool"
