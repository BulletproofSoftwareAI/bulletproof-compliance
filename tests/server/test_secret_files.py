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

    monkeypatch.setattr(os, "open", spy_open)  # the shared reader in bpc.core.signing opens it
    monkeypatch.setattr(os, "stat", spy_stat)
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


# ── review finding 3: permissions ────────────────────────────────────────────
# A container platform's secrets are owned by another uid and readable through a group (0440 in a 0750
# directory). So group read is allowed; any permission for others, and write for group, is refused.


@pytest.mark.parametrize("mode", [0o600, 0o400, 0o640, 0o440])
def test_owner_and_group_read_are_accepted(tmp_path, mode):
    assert read_secret_line(secret(tmp_path / "pw", mode=mode), what="password") == "a long admin password"


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o601, 0o602, 0o660, 0o620, 0o666])
def test_any_other_access_or_group_write_is_refused_naming_the_file_and_mode(tmp_path, mode):
    path = secret(tmp_path / "pw", mode=mode)
    with pytest.raises(SecretFileError) as exc:
        read_secret_line(path, what="password")
    assert str(path) in str(exc.value) and oct(mode) in str(exc.value)
    assert "a long admin password" not in str(exc.value)


def test_init_refuses_a_world_readable_password_file(tmp_path, capsys):
    import base64

    from bpc.server.cli import main

    pw = secret(tmp_path / "pw", mode=0o644)
    totp = secret(tmp_path / "totp", base64.b32encode(os.urandom(20)).decode())
    assert main(["--data-dir", str(tmp_path / "d"), "init", "--origin", "x.test/a", "--org", "A", "--public-url",
                 "https://x.test", "--admin-email", "a@a.test", "--admin-password-file", str(pw),
                 "--totp-secret-file", str(totp)]) == 1
    assert str(pw) in capsys.readouterr().err
    assert not (tmp_path / "d" / "bpcd.json").exists()


def test_generate_if_missing_refuses_to_keep_a_world_readable_token(tmp_path, capsys):
    from bpc.server.cli import main

    out = tmp_path / "t"
    assert main(["token", "generate", "--out", str(out)]) == 0
    os.chmod(out, 0o644)
    capsys.readouterr()
    assert main(["token", "generate", "--out", str(out), "--if-missing"]) == 1
    assert str(out) in capsys.readouterr().err
    os.chmod(out, 0o600)
    assert main(["token", "generate", "--out", str(out), "--if-missing"]) == 0


def test_the_server_refuses_a_world_readable_summary_token(tmp_path):
    from bpc.server.app import create_app
    from bpc.server.cli import main
    from bpc.server.config import ConfigError, ServerConfig

    f = tmp_path / "summary"
    assert main(["token", "generate", "--kind", "summary", "--out", str(f)]) == 0
    os.chmod(f, 0o644)
    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/a", org_name="A", public_url="https://x.test",
                       summary_token_file=str(f))
    with pytest.raises(ConfigError, match="0o644"):
        create_app(cfg, run_jobs=False)


def test_an_oversized_file_is_refused(tmp_path):
    big = secret(tmp_path / "big", "x" * (secretfile.MAX_SECRET_FILE + 1))
    with pytest.raises(SecretFileError, match="over"):
        read_secret_line(big, what="password")
