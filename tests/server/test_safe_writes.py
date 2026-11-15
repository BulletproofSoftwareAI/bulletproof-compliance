"""Temporary files of the write-then-publish steps cannot be planted, followed or reused.

Review finding 5: the temporaries had predictable names (`.<name>.partial`), and bpcd.json's was opened
with O_TRUNC, following a symlink planted there. Every temporary is now a new file with an
unpredictable name, created with O_EXCL (which never follows a symlink), and anything already at an
old-style name is left alone.
"""

import base64
import os

import pytest

from bpc.core.signing import write_new_file
from bpc.server.cli import main
from bpc.server.config import ServerConfig

NAMES = ("bpcd.json", "bpcd.init.json", "keys/ledger-ed25519.pem", "keys/seal-p256.pem", "keys/seal.crt")


def plant(directory_file, victim):
    """A symlink at the old predictable temporary name of `directory_file`, pointing at `victim`."""
    planted = directory_file.with_name(f".{directory_file.name}.partial")
    planted.symlink_to(victim)
    return planted


@pytest.fixture
def victim(tmp_path):
    v = tmp_path / "victim"
    v.write_text("do not touch")
    return v


def test_saving_bpcd_json_does_not_follow_a_planted_temporary(tmp_path, victim):
    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/a", org_name="A", public_url="https://x.test")
    cfg.data_dir.mkdir()
    planted = plant(cfg.data_dir / "bpcd.json", victim)
    cfg.save()
    assert victim.read_text() == "do not touch"
    assert planted.is_symlink()
    assert ServerConfig.load(cfg.data_dir).origin == "x.test/a"


def test_write_new_file_ignores_a_planted_temporary(tmp_path, victim):
    target = tmp_path / "key.pem"
    planted = plant(target, victim)
    write_new_file(target, b"secret bytes", mode=0o600)
    assert target.read_bytes() == b"secret bytes"
    assert victim.read_text() == "do not touch" and planted.is_symlink()
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted([".key.pem.partial", "key.pem", "victim"])


def test_temporaries_have_unpredictable_names(tmp_path, monkeypatch):
    seen = []
    real_link = os.link

    def spy(src, dst, *a, **k):
        seen.append(os.path.basename(src))
        return real_link(src, dst, *a, **k)

    monkeypatch.setattr(os, "link", spy)
    write_new_file(tmp_path / "a", b"1")
    write_new_file(tmp_path / "b", b"2")
    assert len(seen) == 2 and all(n.startswith(".") and n.endswith(".partial") for n in seen)
    assert seen[0] not in (".a.partial",) and seen[1] not in (".b.partial",)


def test_init_with_every_old_temporary_name_planted_leaves_the_targets_alone(tmp_path, victim):
    d = tmp_path / "d"
    (d / "keys").mkdir(parents=True, mode=0o700)
    os.chmod(d, 0o700)
    planted = [plant(d / name, victim) for name in NAMES]
    pw, totp = tmp_path / "pw", tmp_path / "totp"
    pw.write_text("a long admin password")
    totp.write_text(base64.b32encode(os.urandom(20)).decode())
    for f in (pw, totp):
        os.chmod(f, 0o600)
    assert main(["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
                 "https://x.test", "--admin-email", "a@acme.test", "--admin-password-file", str(pw),
                 "--totp-secret-file", str(totp)]) == 0
    assert victim.read_text() == "do not touch"
    assert all(p.is_symlink() for p in planted)
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
