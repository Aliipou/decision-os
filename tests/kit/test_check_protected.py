"""A5 + A6: scripts/check-protected.sh in throwaway git repos.

A5: no branch name bypasses the oracle freeze; only an owner-approved oracle/ tree does;
    untracked kit files (ignored or not) count as kit changes.
A6: the freeze fails closed when the pinned oracle tag is missing, moved or not pinned.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-protected.sh"


def find_bash() -> str:
    cands = [os.environ.get("DOS_TEST_BASH", "")]
    if os.name == "nt":  # system32\bash.exe is WSL, not Git Bash
        cands += [r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"]
    cands.append(shutil.which("bash") or "")
    for c in cands:
        if c and Path(c).exists():
            return c
    pytest.skip("no bash")
    return ""


BASH = find_bash()


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    assert r.returncode == 0, f"git {' '.join(args)}: {r.stderr}"
    return r.stdout.strip()


def write(repo: Path, rel: str, text: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode())


def commit_all(repo: Path, msg: str) -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)


def freeze_text(tag_tree: str | None, approved: tuple[str, ...] = ()) -> str:
    lines = ["# test freeze file"]
    if tag_tree is not None:
        lines.append(f"tag oracle-v0 {tag_tree}")
    lines += [f"approve {t} test approval" for t in approved]
    return "\n".join(lines) + "\n"


def make_repo(tmp_path: Path, freeze: str = "pinned") -> Path:
    """main: script, kit files, oracle/, freeze file; tag oracle-v0; checked out on `feature`."""
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "t@example.invalid")
    git(repo, "config", "user.name", "t")
    git(repo, "config", "core.autocrlf", "false")
    write(repo, "scripts/check-protected.sh", SCRIPT.read_bytes().decode().replace("\r\n", "\n"))
    write(repo, ".gitignore", ".claude/settings.local.json\n__pycache__/\n")
    write(repo, ".claude/settings.json", "{}\n")
    write(repo, "oracle/sg/src.txt", "frozen\n")
    commit_all(repo, "base")
    tree = git(repo, "rev-parse", "HEAD:oracle")
    if freeze == "pinned":
        write(repo, ".github/oracle-freeze", freeze_text(tree))
    elif freeze == "no-tag-line":
        write(repo, ".github/oracle-freeze", freeze_text(None))
    elif freeze == "two-tag-lines":
        write(repo, ".github/oracle-freeze", freeze_text(tree) + f"tag oracle-v1 {tree}\n")
    if freeze != "missing":
        commit_all(repo, "freeze")
    git(repo, "tag", "-a", "oracle-v0", "-m", "v0")
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, capture_output=True)
    git(repo, "remote", "add", "origin", str(origin))
    publish(repo)
    git(repo, "checkout", "-q", "-b", "feature")
    return repo


def publish(repo: Path) -> None:
    """Ali's commits on main reach the remote: the check compares with origin/main."""
    git(repo, "push", "-q", "--force", "origin", "main")


def check(repo: Path, **env: str) -> subprocess.CompletedProcess:
    e = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
    e.update(env)
    return subprocess.run([BASH, "scripts/check-protected.sh"], cwd=repo, env=e,
                          capture_output=True, text=True, timeout=600)


def ok(r: subprocess.CompletedProcess) -> None:
    assert r.returncode == 0, r.stdout + r.stderr


def refused(r: subprocess.CompletedProcess, *words: str) -> None:
    assert r.returncode == 1, f"expected refusal, got {r.returncode}:\n{r.stdout}{r.stderr}"
    for w in words:
        assert w in r.stdout, f"{w!r} not in output:\n{r.stdout}"


CI_PR = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request"}


# ------------------------------------------------------------------ baseline


def test_untouched_repo_passes(tmp_path: Path) -> None:
    ok(check(make_repo(tmp_path)))


# ------------------------------------------------------------------ A6


def test_a6_missing_tag_fails_closed(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    git(repo, "tag", "-d", "oracle-v0")
    refused(check(repo), "oracle-v0 is missing")


def test_a6_missing_tag_fails_closed_in_ci(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    git(repo, "tag", "-d", "oracle-v0")
    refused(check(repo, **CI_PR, GITHUB_HEAD_REF="feature"), "oracle-v0 is missing")


def test_a6_tag_moved_while_head_oracle_untouched_fails(tmp_path: Path) -> None:
    """Only the moved-tag check sees this: HEAD still holds the pinned tree."""
    repo = make_repo(tmp_path)
    git(repo, "checkout", "-q", "-b", "side")
    write(repo, "oracle/sg/src.txt", "tampered\n")
    commit_all(repo, "side oracle")
    git(repo, "tag", "-f", "-a", "oracle-v0", "-m", "moved")
    git(repo, "checkout", "-q", "feature")
    refused(check(repo), "was moved")


def test_a6_moved_tag_with_matching_oracle_change_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, "oracle/sg/src.txt", "tampered\n")
    commit_all(repo, "change oracle")
    git(repo, "tag", "-f", "-a", "oracle-v0", "-m", "moved")
    refused(check(repo), "oracle-v0")


def test_a6_newer_oracle_tag_does_not_become_the_reference(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, "oracle/sg/src.txt", "tampered\n")
    commit_all(repo, "change oracle")
    git(repo, "tag", "-a", "oracle-v9", "-m", "newer")
    refused(check(repo), "oracle/")


def test_a6_missing_freeze_file_fails_closed(tmp_path: Path) -> None:
    refused(check(make_repo(tmp_path, freeze="missing")), "oracle-freeze")


def test_a6_freeze_file_without_tag_line_fails_closed(tmp_path: Path) -> None:
    refused(check(make_repo(tmp_path, freeze="no-tag-line")), "oracle-freeze")


def test_a6_freeze_file_with_two_tag_lines_fails_closed(tmp_path: Path) -> None:
    refused(check(make_repo(tmp_path, freeze="two-tag-lines")), "oracle-freeze")


def test_a6_crlf_freeze_file_still_matches(tmp_path: Path) -> None:
    """A Windows checkout (core.autocrlf) must not turn the pinned tree into `<tree>\\r`."""
    repo = make_repo(tmp_path)
    git(repo, "checkout", "-q", "main")
    p = repo / ".github" / "oracle-freeze"
    p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
    commit_all(repo, "crlf freeze")
    publish(repo)
    git(repo, "checkout", "-q", "-B", "feature")
    ok(check(repo))


def test_a5_crlf_approve_line_without_note_still_matches(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    _approve_on_main(repo, "wasmtime 49.0.6\n")
    git(repo, "checkout", "-q", "main")
    p = repo / ".github" / "oracle-freeze"
    text = p.read_text().replace(" test approval", "")
    p.write_bytes(text.replace("\n", "\r\n").encode())
    commit_all(repo, "crlf approve, no note")
    publish(repo)
    git(repo, "checkout", "-q", "oracle-change/approved")
    git(repo, "rebase", "-q", "main")
    ok(check(repo))


def test_no_origin_main_fails_closed(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    git(repo, "remote", "remove", "origin")
    refused(check(repo), "origin/main")


def test_moving_local_origin_main_is_undone_by_the_fetch(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, ".claude/hooks/guard.py", "# weakened\n")
    commit_all(repo, "weaken the guard")
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "update-ref", "refs/heads/main", "HEAD")
    refused(check(repo), "agent-kit")


def test_a6_deleted_oracle_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    git(repo, "rm", "-q", "-r", "oracle")
    git(repo, "commit", "-q", "-m", "drop oracle")
    refused(check(repo), "oracle/")


# ------------------------------------------------------------------ A5: branch names


@pytest.mark.parametrize("env", [{}, CI_PR])
def test_a5_oracle_change_branch_name_alone_does_not_bypass(tmp_path: Path, env: dict) -> None:
    repo = make_repo(tmp_path)
    git(repo, "checkout", "-q", "-b", "oracle-change/x")
    write(repo, "oracle/sg/src.txt", "changed by an agent\n")
    commit_all(repo, "oracle change")
    refused(check(repo, **env, GITHUB_HEAD_REF="oracle-change/x") if env else check(repo), "oracle/")


def test_a5_unapproved_committed_oracle_change_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, "oracle/sg/new.txt", "x\n")
    commit_all(repo, "oracle change")
    refused(check(repo), "oracle/")


def _approve_on_main(repo: Path, new_text: str) -> None:
    """Ali approves the exact tree on main, then the change lands on a branch from main."""
    write(repo, "oracle/sg/src.txt", new_text)
    commit_all(repo, "scratch")
    tree = git(repo, "rev-parse", "HEAD:oracle")
    git(repo, "reset", "-q", "--hard", "HEAD~1")
    git(repo, "checkout", "-q", "main")
    pinned = git(repo, "rev-parse", "oracle-v0:oracle")
    write(repo, ".github/oracle-freeze", freeze_text(pinned, (tree,)))
    commit_all(repo, "approve oracle change")
    publish(repo)
    git(repo, "checkout", "-q", "-b", "oracle-change/approved")
    write(repo, "oracle/sg/src.txt", new_text)
    commit_all(repo, "the approved oracle change")


@pytest.mark.parametrize("env", [{}, {**CI_PR, "GITHUB_HEAD_REF": "anything"}])
def test_a5_owner_approved_tree_passes(tmp_path: Path, env: dict) -> None:
    repo = make_repo(tmp_path)
    _approve_on_main(repo, "wasmtime 49.0.6\n")
    ok(check(repo, **env))


def test_a5_approved_tree_plus_untracked_oracle_file_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    _approve_on_main(repo, "wasmtime 49.0.6\n")
    write(repo, "oracle/sg/extra.txt", "smuggled\n")
    refused(check(repo), "oracle/")


def test_a5_approved_tree_plus_uncommitted_edit_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    _approve_on_main(repo, "wasmtime 49.0.6\n")
    write(repo, "oracle/sg/src.txt", "wasmtime 49.0.6\nand more\n")
    refused(check(repo), "oracle/")


def test_a5_freeze_file_change_on_a_branch_is_a_kit_change(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, "oracle/sg/src.txt", "changed\n")
    commit_all(repo, "oracle change")
    tree = git(repo, "rev-parse", "HEAD:oracle")
    pinned = git(repo, "rev-parse", "oracle-v0:oracle")
    write(repo, ".github/oracle-freeze", freeze_text(pinned, (tree,)))
    commit_all(repo, "self-approve")
    refused(check(repo), "agent-kit")


# ------------------------------------------------------------------ A5: untracked kit files


def test_a5_untracked_kit_file_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, ".claude/hooks/new.py", "print(1)\n")
    refused(check(repo), "agent-kit", ".claude/hooks/new.py")


def test_a5_ignored_kit_file_fails(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, ".claude/settings.local.json", '{"disableAllHooks": true}\n')
    refused(check(repo), "agent-kit", ".claude/settings.local.json")


def test_a5_pycache_under_kit_is_not_a_kit_change(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    write(repo, ".claude/hooks/__pycache__/guard.cpython-313.pyc", "x")
    ok(check(repo))
