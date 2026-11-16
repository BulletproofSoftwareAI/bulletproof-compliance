"""How init and `init --check` read the keys and the init record: one descriptor, no symlink, bounded.

The rule for the secret files this branch reads (the ledger key when loaded without creating, the seal
key a setup resumes or checks, the init record, the credential and token files): the file is opened
once with O_NOFOLLOW, checked with fstat on that descriptor and read from it; others get no access and
neither group nor others may write (`mode & 0o027 == 0`). Group read is allowed on purpose: a container
platform shares a secret with bpcd through a group (0440 in a 0750 directory).
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from bpc.core.signing import FileSigner, KeyringError
from bpc.server.cli import main
from bpc.server.config import ServerConfig

PASSWORD = "a long admin password"


@pytest.fixture
def finished(tmp_path):
    """A finished setup made in its own process (so every database connection is closed)."""
    import base64

    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    pw, totp = secrets_dir / "pw", secrets_dir / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    d = tmp_path / "d"
    args = init_args(d, pw, totp)
    env = {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}
    proc = subprocess.run([sys.executable, "-m", "bpc.server.cli", *args], capture_output=True, text=True, env=env,
                          timeout=120)
    assert proc.returncode == 0, proc.stderr
    return d, pw, totp


def init_args(d, pw, totp):
    return ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test", "--admin-password-file", str(pw),
            "--totp-secret-file", str(totp)]


def check(d: Path, capsys) -> tuple[int, str]:
    capsys.readouterr()
    code = main(["--data-dir", str(d), "init", "--check"])
    return code, capsys.readouterr().out


# ── final review finding 5: group-shared key mounts ─────────────────────────


@pytest.mark.parametrize("mode", [0o600, 0o400, 0o640, 0o440])
def test_check_accepts_a_ledger_key_the_group_may_read(finished, capsys, mode):
    d, _pw, _totp = finished
    os.chmod(ServerConfig.load(d).ledger_key, mode)
    code, out = check(d, capsys)
    assert code == 0, out


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o601, 0o660, 0o620])
def test_check_refuses_a_ledger_key_others_may_access_or_the_group_may_write(finished, capsys, mode):
    d, _pw, _totp = finished
    key = ServerConfig.load(d).ledger_key
    os.chmod(key, mode)
    code, out = check(d, capsys)
    assert code == 1
    assert "ledger key" in out and oct(mode) in out


@pytest.mark.parametrize("mode", [0o640, 0o440])
def test_the_load_only_loader_takes_a_group_readable_key(tmp_path, mode):
    path = tmp_path / "ledger.pem"
    kid = FileSigner.load_or_create(path).kid
    os.chmod(path, mode)
    assert FileSigner.load(path).kid == kid


def test_the_pre_existing_load_or_create_keeps_its_owner_only_rule(tmp_path):
    """`bpcd serve` loads its key with load_or_create, which predates this branch: unchanged (0o077)."""
    path = tmp_path / "ledger.pem"
    FileSigner.load_or_create(path)
    os.chmod(path, 0o640)
    with pytest.raises(KeyringError, match="permissions"):
        FileSigner.load_or_create(path)


def test_the_ledger_key_is_read_through_one_descriptor_and_a_symlink_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "ledger.pem"
    kid = FileSigner.load_or_create(path).kid
    link = tmp_path / "link.pem"
    link.symlink_to(path)
    with pytest.raises(KeyringError, match="symbolic link"):
        FileSigner.load(link)
    monkeypatch.setattr(os, "stat", lambda *a, **k: pytest.fail("stat() by path"))
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("read by path"))
    assert FileSigner.load(path).kid == kid
