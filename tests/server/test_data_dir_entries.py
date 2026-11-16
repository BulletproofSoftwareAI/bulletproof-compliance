"""No entry planted in the data directory can make init, `init --check` or serve touch another file, and
--check never trusts a database file whose write-ahead log holds committed changes it cannot read.

Each fixed artifact name gets a symbolic link to a victim file outside the data directory. The command
must refuse naming the artifact, and the victim's bytes and mtime must stay as they were.
"""

import base64
import json
import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from bpc.server.cli import main

PASSWORD = "a long admin password"
ARTIFACTS = ["bpcd.lock", "bpcd.json", "bpcd.init.json", "keys/ledger-ed25519.pem", "keys/seal-p256.pem",
             "keys/seal.crt", "server.sqlite", "ledger.sqlite"]
WRITTEN_BY_SERVE = ["bpcd.lock", "server.sqlite", "ledger.sqlite"]  # serve only reads the others


def _env():
    return {k: v for k, v in os.environ.items() if k != "WEB_CONCURRENCY"}


@pytest.fixture
def files(tmp_path):
    s = tmp_path / "secrets"
    s.mkdir()
    pw, totp = s / "pw", s / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    return pw, totp


def init_args(d, pw, totp):
    return ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "admin@acme.test", "--admin-password-file", str(pw),
            "--totp-secret-file", str(totp), "--no-timestamping"]


def finished(tmp_path, pw, totp) -> Path:
    d = tmp_path / "d"
    proc = subprocess.run([sys.executable, "-m", "bpc.server.cli", *init_args(d, pw, totp)], capture_output=True,
                          text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    config = d / "bpcd.json"
    body = json.loads(config.read_text())
    body.update(checkpoint_interval_s=0, sync_interval_s=0)
    config.write_text(json.dumps(body))
    return d


def serve(d, monkeypatch) -> int:
    def run(app, **_kw):
        with TestClient(app):
            pass

    monkeypatch.setattr(uvicorn, "run", run)
    return main(["--data-dir", str(d), "serve"])


def plant(d: Path, name: str, victim: Path) -> None:
    entry = d / name
    entry.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for p in (entry, entry.with_name(entry.name + "-wal"), entry.with_name(entry.name + "-shm")):
        if p.exists() or p.is_symlink():
            p.unlink()
    entry.symlink_to(victim)


@pytest.fixture
def victim(tmp_path):
    v = tmp_path / "victim.txt"
    v.write_bytes(b"someone else's file, which bpcd must never touch\n")
    os.utime(v, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    return v


def untouched(victim: Path) -> tuple[bytes, int]:
    return victim.read_bytes(), victim.stat().st_mtime_ns


@pytest.mark.parametrize("name", ARTIFACTS)
def test_a_fresh_init_refuses_a_planted_symlink(tmp_path, files, victim, capsys, name):
    pw, totp = files
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    before = untouched(victim)
    plant(d, name, victim)
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert Path(name).name in capsys.readouterr().err
    assert untouched(victim) == before


@pytest.mark.parametrize("name", ARTIFACTS)
def test_check_and_serve_refuse_or_leave_alone_a_planted_symlink(tmp_path, files, victim, capsys, monkeypatch, name):
    pw, totp = files
    d = finished(tmp_path, pw, totp)
    before = untouched(victim)
    plant(d, name, victim)
    capsys.readouterr()
    check_code = main(["--data-dir", str(d), "init", "--check"])
    out = capsys.readouterr().out
    serve_code = serve(d, monkeypatch)
    err = capsys.readouterr().err
    assert untouched(victim) == before
    assert check_code == 1 and serve_code == 1 or name not in WRITTEN_BY_SERVE
    if name in WRITTEN_BY_SERVE:
        assert Path(name).name in out and Path(name).name in err
    assert check_code == serve_code or name == "bpcd.init.json"  # the init record is --check's alone


def test_the_lock_refuses_a_hard_link_and_a_foreign_entry(tmp_path, victim):
    from bpc.server.app import single_process_lock
    from bpc.server.config import SingleProcessError

    lock = tmp_path / "bpcd.lock"
    os.link(victim, lock)  # a second name for someone's file
    before = untouched(victim)
    with pytest.raises(SingleProcessError, match="bpcd.lock"):
        with single_process_lock(lock):
            pass
    assert untouched(victim) == before
    lock.unlink()
    os.mkfifo(lock, 0o600)
    with pytest.raises(SingleProcessError, match="bpcd.lock"):
        with single_process_lock(lock):
            pass


# ── finding 2: committed changes in the write-ahead log ─────────────────────

DISABLE_AND_DIE = textwrap.dedent("""
    import os, signal, sqlite3, sys
    con = sqlite3.connect(sys.argv[1], isolation_level=None)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("UPDATE users SET disabled_ts = '2026-01-01T00:00:00Z'")  # committed, in the WAL only
    os.kill(os.getpid(), signal.SIGKILL)
""")


def test_check_does_not_report_complete_from_a_database_file_behind_its_wal(tmp_path, files, capsys):
    pw, totp = files
    d = finished(tmp_path, pw, totp)
    db = d / "server.sqlite"
    proc = subprocess.run([sys.executable, "-c", DISABLE_AND_DIE, str(db)], env=_env(), timeout=60)
    assert proc.returncode == -signal.SIGKILL
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    assert con.execute("SELECT COUNT(*) FROM users WHERE disabled_ts IS NULL").fetchone()[0] == 0  # the truth
    con.close()
    listing = {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in d.iterdir()}
    capsys.readouterr()
    assert main(["--data-dir", str(d), "init", "--check"]) == 1
    out = capsys.readouterr().out
    assert "server.sqlite" in out
    assert {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in d.iterdir()} == listing  # wrote nothing
    # The unattended rerun (it may write, under the lock) settles the log, then judges the current state.
    capsys.readouterr()
    assert main(init_args(d, pw, totp)) == 1
    assert "admin" in capsys.readouterr().err
