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


def init_cmd(d, tmp_path):
    pw, totp = tmp_path / "pw", tmp_path / "totp"
    if not pw.exists():
        pw.write_text("a long admin password")
        totp.write_text(base64.b32encode(os.urandom(20)).decode())
        for f in (pw, totp):
            os.chmod(f, 0o600)
    return ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "a@acme.test", "--admin-password-file", str(pw),
            "--totp-secret-file", str(totp)]


def test_init_with_every_old_temporary_name_planted_refuses_and_leaves_the_targets_alone(tmp_path, victim, capsys):
    """Planted entries are not temporaries bpcd wrote (those are regular files with a random part), so the
    data directory is not empty: init refuses to start a setup there and touches nothing."""
    d = tmp_path / "d"
    (d / "keys").mkdir(parents=True, mode=0o700)
    os.chmod(d, 0o700)
    planted = [plant(d / name, victim) for name in NAMES]
    capsys.readouterr()
    assert main(init_cmd(d, tmp_path)) == 1
    assert ".bpcd.json.partial" in capsys.readouterr().err
    assert victim.read_text() == "do not touch"
    assert all(p.is_symlink() for p in planted)
    assert not (d / "bpcd.init.json").exists() and not (d / "keys" / "ledger-ed25519.pem").exists()


@pytest.mark.parametrize("name", [".bpcd.json.abcd1234.partial", ".bpcd.init.json.zz_99xyz.partial"])
def test_a_directory_named_like_a_temporary_is_not_ignored(tmp_path, capsys, name):
    d = tmp_path / "d"
    (d / name).mkdir(parents=True)
    capsys.readouterr()
    assert main(init_cmd(d, tmp_path)) == 1
    assert name in capsys.readouterr().err
    assert not (d / "bpcd.init.json").exists()


@pytest.mark.parametrize("name", [".notes.partial", ".bpcd.json.partial", ".other.abcd1234.partial",
                                  ".bpcd.json.ABCD1234.partial", ".bpcd.json.abc.partial"])
def test_only_names_bpcds_own_writer_produces_are_ignored(tmp_path, capsys, name):
    d = tmp_path / "d"
    d.mkdir()
    (d / name).write_text("x")
    capsys.readouterr()
    assert main(init_cmd(d, tmp_path)) == 1
    assert name in capsys.readouterr().err


def test_a_real_leftover_temporary_is_ignored(tmp_path):
    """What a run killed while writing the init record leaves: a regular file with mkstemp's random part."""
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    (d / ".bpcd.init.json.k3_9q2zx.partial").write_text("{half")
    assert main(init_cmd(d, tmp_path)) == 0
    assert main(["--data-dir", str(d), "init", "--check"]) == 0
