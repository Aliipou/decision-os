"""B: the owner decisions of 2026-12-14 are recorded in ESCALATION.md, old text unchanged."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HEADING = "## Owner decisions 2026-12-14"

# (item, phrase that must appear in that item's entry)
REQUIRED = [
    ("E9", "wasmtime 49.0.6"),
    ("E9", "oracle change"),
    ("E5", "same verdict and fingerprint"),
    ("E5", "verifies its own signatures"),
    ("E6", "decided by policy, never taken from the request"),
    ("E6", "sovereignty flags are dropped"),
    ("E6", "per-session cumulative ceilings are out of scope"),
    ("E8", "fail-closed divergence"),
    ("E11", "fail-closed divergence"),
    ("E12", "fail-closed divergence"),
    ("E10", "separate host"),
    ("E10", "one canonical log path"),
    ("E10", "migration only"),
    ("E15", "owned-only"),
    ("E16", "not_before"),
    ("E16", "depth counter"),
    ("E33", "trusted path"),
    ("Consent", "a delegator of the actor may not consent for it"),
    ("T1", "never deceive"),
    ("T2", "typed remedy"),
    ("T3", "never retaliate"),
    ("T4", "no ownership of persons"),
    ("T5", "unanimity"),
    ("T6", "no opt-out delegation"),
    ("T7", "always revocable"),
    ("T8", "non-violation"),
]


def section() -> str:
    text = (ROOT / "ESCALATION.md").read_text(encoding="utf-8")
    assert text.count(HEADING) == 1, "the section must exist exactly once"
    return text.split(HEADING, 1)[1]


def entry(sec: str, item: str) -> str:
    for block in sec.split("\n- ")[1:]:
        if block.startswith(f"**{item}"):
            return block
    raise AssertionError(f"no entry for {item}")


@pytest.mark.parametrize("item,phrase", REQUIRED)
def test_decision_recorded(item: str, phrase: str) -> None:
    assert phrase.lower() in entry(section(), item).lower()


def test_existing_text_is_an_unchanged_prefix() -> None:
    r = subprocess.run(["git", "-C", str(ROOT), "show", "origin/main:ESCALATION.md"],
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        pytest.skip("origin/main not available")
    old = r.stdout.replace("\r\n", "\n")
    new = (ROOT / "ESCALATION.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert new.startswith(old.rstrip("\n")), "existing ESCALATION.md text was changed"
