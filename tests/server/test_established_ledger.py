"""Once a data directory has a ledger, no command starts a new one in its place.

The first start creates `ledger.sqlite`. Until then a missing ledger is a fresh install. `init --check` and
`serve` used to accept a missing or empty ledger for ever: after the server had recorded evidence, removing
`ledger.sqlite` (and its sidecars) left `--check` reporting a complete setup, and the next start made a new,
empty ledger at the same origin, with the same key. The audit history was gone and nothing said so.

The store (`server.sqlite`) now remembers the ledger the data directory established, recorded right after
that ledger exists. From then on a missing, empty or replaced ledger is refused by `init --check`, `serve`
and every command that opens the ledger, and nothing is created. An install from before this (a ledger,
nothing remembered) is taken as it is and remembered by its next start or unattended init rerun.
"""

import base64
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import textwrap

import pytest

from bpc.core.ledger import Ledger, LedgerError
from bpc.core.signing import FileSigner
from bpc.server.cli import main
from bpc.server.config import ServerConfig
from bpc.server.store import Store

from .test_check_serve_parity import SERVE_ONCE, _env, listing, run_check, run_serve
from .test_data_dir_directories import PASSWORD, finished, init_args

SIDECARS = ["", "-wal", "-shm", "-journal"]
LEDGER_COMMANDS = [["retention", "run"], ["controls", "status", "api"]]  # each opens the ledger
RESET = "remove the whole data directory"  # every refusal names the deliberate way out


def bpcd(d, *argv):
    """A bpcd command as its own process, as an operator runs it: its database connections end with it."""
    return subprocess.run([sys.executable, "-m", "bpc.server.cli", "--data-dir", str(d), *argv],
                          capture_output=True, text=True, env=_env(), timeout=120)


@pytest.fixture(scope="module")
def templates(tmp_path_factory):
    """Two finished setups made by the same command: `fresh` was never started, `served` was started once."""
    root = tmp_path_factory.mktemp("established")
    secrets_dir = root / "secrets"
    secrets_dir.mkdir()
    pw, totp = secrets_dir / "pw", secrets_dir / "totp"
    pw.write_text(PASSWORD + "\n")
    totp.write_text(base64.b32encode(bytes(range(1, 21))).decode() + "\n")
    for f in (pw, totp):
        os.chmod(f, 0o600)
    fresh = finished(root, pw, totp, name="fresh")
    served = finished(root, pw, totp, name="served")
    assert bpcd(served, "project", "add", "api", "--name", "Api").returncode == 0
    serve_once = root / "serve_once.py"
    serve_once.write_text(SERVE_ONCE)
    proc = subprocess.run([sys.executable, str(serve_once), "--data-dir", str(served), "serve"],
                          capture_output=True, text=True, env=_env(), timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert (served / "ledger.sqlite").is_file()
    return root


@pytest.fixture
def root(templates, tmp_path):
    copy = tmp_path / "r"
    shutil.copytree(templates, copy, symlinks=True)
    return copy


@pytest.fixture
def served(root):
    return root / "served"


@pytest.fixture
def fresh(root):
    return root / "fresh"


def ledger_db(d):
    return ServerConfig.load(d).ledger_db


def remove_ledger(d) -> None:
    db = ledger_db(d)
    for suffix in SIDECARS:
        entry = db.with_name(db.name + suffix)
        if os.path.lexists(entry):
            entry.unlink()


def remembered(d):
    """What the store remembers of the ledger, read without writing; None if nothing (or no such table)."""
    con = sqlite3.connect(f"file:{ServerConfig.load(d).store_db}?mode=ro", uri=True)
    try:
        return con.execute("SELECT anchor_public_key, anchor_not_before FROM ledger_established").fetchone()
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()


def from_before(d):
    """Make a never-started setup an install from before bpcd remembered its ledger: a project and a ledger,
    created the way an earlier version's first start created it (the `Ledger` class alone), nothing
    remembered in the store."""
    assert bpcd(d, "project", "add", "api", "--name", "Api").returncode == 0
    cfg = ServerConfig.load(d)
    Ledger(cfg.ledger_db, cfg.blob_dir, signer=FileSigner.load(cfg.ledger_key), origin=cfg.origin).close()
    assert remembered(d) is None
    return d


def anchor(d):
    con = sqlite3.connect(f"file:{ledger_db(d)}?mode=ro", uri=True)
    try:
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
    finally:
        con.close()
    return meta["anchor_public_key"], meta["anchor_not_before"]


def assert_refused_everywhere(d, monkeypatch, capsys, phrase) -> None:
    """--check (writing nothing), serve and each command that opens the ledger exit 1 naming `phrase` and
    the way to start over; none of them leaves a ledger that was not there, or changes one that was."""
    db = ledger_db(d)
    before = listing(d)
    capsys.readouterr()
    assert run_check(d) == 1
    out = capsys.readouterr().out
    assert listing(d) == before, "--check wrote something"
    assert phrase in out and RESET in out, out
    assert run_serve(d, monkeypatch) == 1
    err = capsys.readouterr().err
    assert phrase in err and RESET in err, err
    for argv in LEDGER_COMMANDS:
        proc = bpcd(d, *argv)
        assert proc.returncode == 1 and phrase in proc.stderr and RESET in proc.stderr, (argv, proc.stderr)
        assert "Traceback" not in proc.stderr, proc.stderr
    after = listing(d)
    assert after.get(db.name) == before.get(db.name), "the ledger file was created or written"


# ── the reviewed case ────────────────────────────────────────────────────────


def test_a_ledger_removed_after_the_first_start_is_refused_never_recreated(served, monkeypatch, capsys):
    assert run_check(served) == 0
    remove_ledger(served)
    assert_refused_everywhere(served, monkeypatch, capsys, "does not start a new ledger")
    assert not os.path.lexists(ledger_db(served))


def test_an_emptied_ledger_is_refused(served, monkeypatch, capsys):
    remove_ledger(served)
    ledger_db(served).write_bytes(b"")
    os.chmod(ledger_db(served), 0o600)
    assert_refused_everywhere(served, monkeypatch, capsys, "does not start a new ledger")


def test_a_new_ledger_of_the_same_origin_and_key_put_in_its_place_is_refused(served, monkeypatch, capsys):
    cfg = ServerConfig.load(served)
    was = anchor(served)
    remove_ledger(served)
    Ledger(cfg.ledger_db, cfg.blob_dir, signer=FileSigner.load(cfg.ledger_key), origin=cfg.origin).close()
    assert anchor(served) != was  # a valid ledger for this origin and key, but another one
    assert_refused_everywhere(served, monkeypatch, capsys, "is not the ledger this data directory established")


def test_the_ledger_restored_from_a_backup_is_accepted_again(served, tmp_path, monkeypatch):
    backup = tmp_path / "ledger.backup"
    shutil.copy2(ledger_db(served), backup)
    remove_ledger(served)
    assert run_check(served) == 1
    shutil.copy2(backup, ledger_db(served))
    assert run_check(served) == 0
    assert run_serve(served, monkeypatch) == 0
    assert bpcd(served, "controls", "status", "api").returncode == 0


def test_the_ledger_class_itself_refuses_to_create_one_that_was_established(tmp_path, signer):
    established = {"anchor_public_key": "A" * 43, "anchor_not_before": "2026-01-01T00:00:00.000000Z"}
    db = tmp_path / "ledger.sqlite"
    with pytest.raises(LedgerError, match="does not start a new ledger"):
        Ledger(db, tmp_path / "blobs", signer=signer, origin="x.test/acme", established=established)
    assert not os.path.lexists(db)


# ── a fresh install, and one from before ─────────────────────────────────────


def test_a_fresh_install_starts_as_before_and_its_first_start_remembers_the_ledger(fresh, monkeypatch):
    assert not os.path.lexists(ledger_db(fresh))
    assert remembered(fresh) is None
    before = listing(fresh)
    assert run_check(fresh) == 0  # a ledger that is not there yet is created by the first start
    assert listing(fresh) == before
    assert run_serve(fresh, monkeypatch) == 0
    assert remembered(fresh) == anchor(fresh)
    assert run_check(fresh) == 0  # and the remembered row is in the database file, where --check reads it


def test_an_install_from_before_is_accepted_and_remembered_by_its_next_start(fresh, monkeypatch, capsys):
    served = from_before(fresh)
    before = listing(served)
    assert run_check(served) == 0
    assert listing(served) == before, "--check wrote something"
    assert remembered(served) is None  # --check never records it
    assert run_serve(served, monkeypatch) == 0
    assert remembered(served) == anchor(served)
    assert run_check(served) == 0
    remove_ledger(served)
    assert_refused_everywhere(served, monkeypatch, capsys, "does not start a new ledger")


def test_an_install_from_before_is_remembered_by_the_unattended_init_rerun(root, fresh, capsys):
    served = from_before(fresh)
    rerun = init_args(served, root / "secrets" / "pw", root / "secrets" / "totp")
    assert main(rerun) == 0
    assert remembered(served) == anchor(served)
    assert run_check(served) == 0
    store = ServerConfig.load(served).store_db
    before = store.read_bytes()
    assert main(rerun) == 0  # nothing left to record: the rerun writes nothing to the store again
    assert store.read_bytes() == before
    assert run_check(served) == 0
    remove_ledger(served)
    capsys.readouterr()
    assert main(rerun) == 1  # and the rerun refuses the loss like --check and serve
    assert "does not start a new ledger" in capsys.readouterr().err
    assert not os.path.lexists(ledger_db(served))


def test_the_unattended_rerun_of_a_never_started_install_records_nothing(root, fresh):
    rerun = init_args(fresh, root / "secrets" / "pw", root / "secrets" / "totp")
    assert main(rerun) == 0
    assert remembered(fresh) is None
    assert not os.path.lexists(ledger_db(fresh))
    assert run_check(fresh) == 0


KILLED_BEFORE_REMEMBERING = textwrap.dedent("""
    import os
    import signal
    import sys

    import uvicorn
    from fastapi.testclient import TestClient

    from bpc.server.store import Store

    def killed(self, identity):
        os.kill(os.getpid(), signal.SIGKILL)

    Store.establish_ledger = killed

    def run(app, **kw):
        with TestClient(app):
            pass

    uvicorn.run = run

    from bpc.server.cli import main

    sys.exit(main(sys.argv[1:]))
""")


def test_a_first_start_killed_between_creating_the_ledger_and_remembering_it_is_repaired(
        root, fresh, monkeypatch, capsys):
    """The ledger first, the remembered row second: a kill between the two leaves a ledger and no row, which
    the next run records. Never a row without a ledger, which would refuse for ever. The killed server left
    its write-ahead log behind, which the unattended rerun settles, as after any kill."""
    script = root / "killed.py"
    script.write_text(KILLED_BEFORE_REMEMBERING)
    proc = subprocess.run([sys.executable, str(script), "--data-dir", str(fresh), "serve"], capture_output=True,
                          text=True, env=_env(), timeout=120)
    assert proc.returncode == -signal.SIGKILL, proc.stderr
    assert remembered(fresh) is None
    created = anchor(fresh)  # the ledger exists (in its write-ahead log, at least)
    assert main(init_args(fresh, root / "secrets" / "pw", root / "secrets" / "totp")) == 0
    assert remembered(fresh) == created == anchor(fresh)
    assert run_check(fresh) == 0
    assert run_serve(fresh, monkeypatch) == 0
    remove_ledger(fresh)
    assert_refused_everywhere(fresh, monkeypatch, capsys, "does not start a new ledger")


def test_a_command_that_opens_the_ledger_remembers_it_too(fresh):
    """`bpcd controls status` on a never-started install creates the ledger, as before; it is remembered."""
    assert bpcd(fresh, "project", "add", "api", "--name", "Api").returncode == 0
    assert bpcd(fresh, "controls", "status", "api").returncode == 0
    assert remembered(fresh) == anchor(fresh)
    assert run_check(fresh) == 0


# ── the deliberate reset, and the store the row lives in ─────────────────────


def test_removing_the_whole_data_directory_and_running_init_again_starts_over(root, served, monkeypatch):
    remove_ledger(served)
    assert run_check(served) == 1
    shutil.rmtree(served)
    assert main(init_args(served, root / "secrets" / "pw", root / "secrets" / "totp")) == 0
    config = served / "bpcd.json"
    body = json.loads(config.read_text())
    body.update(checkpoint_interval_s=0, sync_interval_s=0)  # no jobs, no network
    config.write_text(json.dumps(body))
    assert run_check(served) == 0
    assert run_serve(served, monkeypatch) == 0
    assert remembered(served) == anchor(served)


@pytest.mark.parametrize("argv", [["project", "add", "web", "--name", "Web"], ["token", "mint", "api", "--label", "ci"],
                                  *LEDGER_COMMANDS], ids=lambda a: " ".join(a[:2]))
def test_no_command_recreates_a_missing_store(served, capsys, argv):
    """The store holds the users, the tokens and the remembered ledger. `--check` and serve refuse a missing
    one; the other commands used to make a new, empty store, and with it a data directory that remembers no
    ledger."""
    cfg = ServerConfig.load(served)
    for suffix in SIDECARS:
        entry = cfg.store_db.with_name(cfg.store_db.name + suffix)
        if os.path.lexists(entry):
            entry.unlink()
    remove_ledger(served)
    capsys.readouterr()
    assert main(["--data-dir", str(served), *argv]) == 1
    assert "server.sqlite is missing" in capsys.readouterr().err
    assert not os.path.lexists(cfg.store_db) and not os.path.lexists(cfg.ledger_db)
