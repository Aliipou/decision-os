from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

WORKER = textwrap.dedent(
    """
    import sys, time
    from pathlib import Path
    from decision_os_min.gateway.locking import file_lock
    lock, ctr, n = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
    for _ in range(n):
        with file_lock(lock):
            v = int(ctr.read_text() or "0")
            time.sleep(0.002)
            ctr.write_text(str(v + 1))
    """
)


def test_read_modify_write_not_lost_across_8_processes(tmp_path: Path) -> None:
    lock, ctr = tmp_path / "l" / "x.lock", tmp_path / "c.txt"
    ctr.write_text("0")
    ps = [
        subprocess.Popen([sys.executable, "-c", WORKER, str(lock), str(ctr), "25"])
        for _ in range(8)
    ]
    assert [p.wait(timeout=240) for p in ps] == [0] * 8
    assert int(ctr.read_text()) == 200


def test_lock_released_when_body_raises(tmp_path: Path) -> None:
    from decision_os_min.gateway.locking import file_lock

    p = tmp_path / "x.lock"
    try:
        with file_lock(p):
            raise RuntimeError("x")
    except RuntimeError:
        pass
    with file_lock(p):  # would deadlock/hang if not released (other fd, same proc)
        pass
