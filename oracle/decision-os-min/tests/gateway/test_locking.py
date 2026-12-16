"""file_lock: cross-process exclusion without writing to the lock file (E17)."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

from decision_os_min.gateway.locking import file_lock

_PROBE = textwrap.dedent(
    """
    import os, sys
    p = sys.argv[1]
    fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o600)
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            print("blocked")
        else:
            print("acquired")
    else:
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("blocked")
        else:
            print("acquired")
    """
)


def _probe(path: Path) -> str:
    out = subprocess.run(
        [sys.executable, "-c", _PROBE, str(path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return out.stdout.strip()


def test_lock_never_writes_to_the_lock_file(tmp_path: Path) -> None:
    # A write to byte 0 races with another process that already holds the
    # lock on byte 0 (Windows: EACCES). The lock must work on an empty file.
    p = tmp_path / "x.lock"
    with file_lock(p):
        assert p.stat().st_size == 0
    assert p.stat().st_size == 0


def test_lock_on_empty_file_excludes_another_process(tmp_path: Path) -> None:
    p = tmp_path / "x.lock"
    with file_lock(p):
        assert _probe(p) == "blocked"
    assert _probe(p) == "acquired"
