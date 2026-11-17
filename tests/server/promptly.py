"""Run a command in-process with a time bound, so a check that blocks on a FIFO fails instead of hanging.

A reader that opens a FIFO without O_NONBLOCK blocks until a writer opens it. When the bound passes, every
FIFO beneath `root` is opened for writing and closed again: that releases such a reader (it then reads end of
file), the command finishes, and the test fails naming the bound. No sleep decides an outcome: the bound only
turns a hang into a failure.
"""

from __future__ import annotations

import errno
import os
import stat
import threading
from pathlib import Path

import pytest

BOUND_S = 30


def _release_fifo_readers(root: Path) -> list[str]:
    released = []
    for p in root.rglob("*"):
        try:
            if not stat.S_ISFIFO(os.lstat(p).st_mode):
                continue
            fd = os.open(p, os.O_WRONLY | os.O_NONBLOCK)
        except OSError as exc:
            if exc.errno in (errno.ENXIO, errno.ENOENT):  # no reader is waiting on it, or it is gone
                continue
            raise
        os.close(fd)
        released.append(str(p))
    return released


def call_promptly(fn, *args, root: Path, bound_s: float = BOUND_S):  # type: ignore[no-untyped-def]
    """fn(*args), failing the test if it has not returned within `bound_s` seconds."""
    result: dict[str, object] = {}

    def target() -> None:
        try:
            result["value"] = fn(*args)
        except BaseException as exc:  # re-raised in the test's thread
            result["error"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(bound_s)
    if t.is_alive():
        released = _release_fifo_readers(root)
        t.join(bound_s)
        pytest.fail(f"did not return within {bound_s} s; it was blocked on a FIFO among {released}")
    if "error" in result:
        raise result["error"]  # type: ignore[misc]
    return result["value"]
