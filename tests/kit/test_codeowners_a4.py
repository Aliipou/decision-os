"""A4: workflows (and the oracle freeze file) are code-owned."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def owners() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ln in (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        path, *who = ln.split()
        out[path] = who
    return out


def test_every_line_is_well_formed() -> None:
    for path, who in owners().items():
        assert path.startswith("/"), path
        assert who and all(w.startswith("@") for w in who), path


def test_workflows_directory_is_owned() -> None:
    assert owners().get("/.github/workflows/") == ["@Aliipou"]


def test_oracle_freeze_file_is_owned() -> None:
    assert owners().get("/.github/oracle-freeze") == ["@Aliipou"]
