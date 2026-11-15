"""How bpcd reads a secret file: one descriptor, never through a symlink, never blocking, bounded.

Review finding 2: the file was checked with stat() and then read by opening the path again, so a swap
between the two could pass the checks with one file and read another; symlinks were followed, and the
size check was on whatever the path named at that moment.
"""

import os
import threading

import pytest

from bpc.server import secretfile
from bpc.server.secretfile import SecretFileError, read_secret_line


def secret(path, text="a long admin password", mode=0o600):
    path.write_text(text)
    os.chmod(path, mode)
    return path


def test_a_symlink_is_refused_naming_the_file(tmp_path):
    real = secret(tmp_path / "real")
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SecretFileError) as exc:
        read_secret_line(link, what="password")
    assert str(link) in str(exc.value) and "symbolic link" in str(exc.value)
    assert "a long admin password" not in str(exc.value)


def test_the_file_is_opened_once_without_following_links_and_never_by_path_again(tmp_path, monkeypatch):
    path = secret(tmp_path / "pw")
    opens, stats = [], []
    real_open, real_stat = os.open, os.stat

    def spy_open(p, flags, *a, **k):
        if os.fspath(p) == str(path):
            opens.append(flags)
        return real_open(p, flags, *a, **k)

    def spy_stat(p, *a, **k):
        if os.fspath(p) == str(path):
            stats.append(p)
        return real_stat(p, *a, **k)

    monkeypatch.setattr(secretfile.os, "open", spy_open)
    monkeypatch.setattr(secretfile.os, "stat", spy_stat)
    monkeypatch.setattr(type(path), "read_bytes", lambda self: pytest.fail("read the path a second time"))
    assert read_secret_line(path, what="password") == "a long admin password"
    assert len(opens) == 1 and stats == []
    assert opens[0] & os.O_NOFOLLOW and opens[0] & os.O_CLOEXEC and opens[0] & os.O_NONBLOCK


def test_a_fifo_is_refused_at_once_instead_of_hanging(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    outcome = []

    def read():
        try:
            read_secret_line(fifo, what="password")
        except SecretFileError as exc:
            outcome.append(str(exc))

    t = threading.Thread(target=read, daemon=True)
    t.start()
    t.join(5)
    if t.is_alive():  # unblock the reader before failing, so the test run does not hang
        with open(fifo, "w"):
            pass
        pytest.fail("reading a FIFO blocked")
    assert outcome and "not a regular file" in outcome[0] and str(fifo) in outcome[0]


def test_an_oversized_file_is_refused(tmp_path):
    big = secret(tmp_path / "big", "x" * (secretfile.MAX_SECRET_FILE + 1))
    with pytest.raises(SecretFileError, match="over"):
        read_secret_line(big, what="password")
